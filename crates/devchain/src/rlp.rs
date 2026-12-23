//! The part of RLP that frame transactions use: byte strings and lists.

/// An RLP item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Item {
    /// A byte string.
    Bytes(Vec<u8>),
    /// A list.
    List(Vec<Item>),
}

fn header(out: &mut Vec<u8>, short: u8, len: usize) {
    if len < 56 {
        out.push(short + len as u8);
    } else {
        let be = len.to_be_bytes();
        let skip = be.iter().take_while(|b| **b == 0).count();
        out.push(short + 55 + (be.len() - skip) as u8);
        out.extend_from_slice(&be[skip..]);
    }
}

impl Item {
    /// An unsigned integer, big-endian without leading zeros.
    #[must_use]
    pub fn uint(be: &[u8]) -> Self {
        let skip = be.iter().take_while(|b| **b == 0).count();
        Self::Bytes(be[skip..].to_vec())
    }

    /// The encoding.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.write(&mut out);
        out
    }

    fn write(&self, out: &mut Vec<u8>) {
        match self {
            Self::Bytes(b) if b.len() == 1 && b[0] < 0x80 => out.push(b[0]),
            Self::Bytes(b) => {
                header(out, 0x80, b.len());
                out.extend_from_slice(b);
            }
            Self::List(items) => {
                let mut body = Vec::new();
                for i in items {
                    i.write(&mut body);
                }
                header(out, 0xc0, body.len());
                out.extend_from_slice(&body);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Item::{self, Bytes, List};

    #[test]
    fn the_yellow_papers_examples() {
        assert_eq!(Bytes(b"dog".to_vec()).encode(), [0x83, b'd', b'o', b'g']);
        assert_eq!(List(vec![Bytes(b"cat".to_vec()), Bytes(b"dog".to_vec())]).encode()[0], 0xc8);
        assert_eq!(Bytes(vec![]).encode(), [0x80]);
        assert_eq!(List(vec![]).encode(), [0xc0]);
        assert_eq!(Item::uint(&[0, 0, 0x0f]).encode(), [0x0f]);
        assert_eq!(Item::uint(&[0x04, 0x00]).encode(), [0x82, 0x04, 0x00]);
        assert_eq!(Item::uint(&[0]).encode(), [0x80]);
        let long = Bytes(b"Lorem ipsum dolor sit amet, consectetur adipisicing elit".to_vec()).encode();
        assert_eq!(&long[..2], [0xb8, 0x38]);
        let set =
            List(vec![List(vec![]), List(vec![List(vec![])]), List(vec![List(vec![]), List(vec![List(vec![])])])]);
        assert_eq!(set.encode(), [0xc7, 0xc0, 0xc1, 0xc0, 0xc3, 0xc0, 0xc1, 0xc0]);
    }
}

/// Decodes one item that fills `b`, refusing every non-canonical form.
#[must_use]
pub fn decode(b: &[u8]) -> Option<Item> {
    let (item, rest) = one(b)?;
    rest.is_empty().then_some(item)
}

fn long(b: &[u8], n: usize) -> Option<(usize, &[u8])> {
    let be = b.get(..n)?;
    if be.first() == Some(&0) || n > 8 {
        return None;
    }
    let len = be.iter().fold(0usize, |a, x| (a << 8) | usize::from(*x));
    (len >= 56).then_some((len, &b[n..]))
}

fn one(b: &[u8]) -> Option<(Item, &[u8])> {
    let (&first, rest) = b.split_first()?;
    let (len, rest, list) = match first {
        0x00..=0x7f => return Some((Item::Bytes(vec![first]), rest)),
        0x80..=0xb7 => (usize::from(first - 0x80), rest, false),
        0xb8..=0xbf => {
            let (len, rest) = long(rest, usize::from(first - 0xb7))?;
            (len, rest, false)
        }
        0xc0..=0xf7 => (usize::from(first - 0xc0), rest, true),
        0xf8..=0xff => {
            let (len, rest) = long(rest, usize::from(first - 0xf7))?;
            (len, rest, true)
        }
    };
    let (body, rest) = (rest.get(..len)?, &rest[len..]);
    if !list {
        if len == 1 && body[0] < 0x80 {
            return None;
        }
        return Some((Item::Bytes(body.to_vec()), rest));
    }
    let mut items = vec![];
    let mut body = body;
    while !body.is_empty() {
        let (item, r) = one(body)?;
        items.push(item);
        body = r;
    }
    Some((Item::List(items), rest))
}

#[cfg(test)]
mod decoding {
    use super::{Item, decode};

    #[test]
    fn round_trips_and_refuses_non_canonical_forms() {
        let x =
            Item::List(vec![Item::uint(&[5]), Item::Bytes(vec![0x80]), Item::Bytes(vec![7; 60]), Item::List(vec![])]);
        assert_eq!(decode(&x.encode()), Some(x));
        assert_eq!(decode(&[0x81, 0x05]), None, "a single small byte in a string header");
        assert_eq!(decode(&[0xb8, 0x05, 1, 2, 3, 4, 5]), None, "a long header for a short string");
        assert_eq!(decode(&[0x83, 1, 2]), None, "truncated");
        assert_eq!(decode(&[0x05, 0x05]), None, "trailing bytes");
    }
}
