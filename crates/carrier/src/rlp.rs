//! RLP encoding of byte strings and lists.

pub(crate) enum Rlp {
    Bytes(Vec<u8>),
    List(Vec<Rlp>),
}

pub(crate) fn uint(n: u128) -> Rlp {
    let be = n.to_be_bytes();
    let skip = be.iter().take_while(|b| **b == 0).count();
    Rlp::Bytes(be[skip..].to_vec())
}

fn length(out: &mut Vec<u8>, base: u8, n: usize) {
    if n <= 55 {
        out.push(base + n as u8);
    } else {
        let be = n.to_be_bytes();
        let skip = be.iter().take_while(|b| **b == 0).count();
        out.push(base + 55 + (be.len() - skip) as u8);
        out.extend_from_slice(&be[skip..]);
    }
}

impl Rlp {
    pub(crate) fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Self::Bytes(b) if b.len() == 1 && b[0] <= 0x7f => out.push(b[0]),
            Self::Bytes(b) => {
                length(out, 0x80, b.len());
                out.extend_from_slice(b);
            }
            Self::List(items) => {
                let mut inner = Vec::new();
                items.iter().for_each(|i| i.encode(&mut inner));
                length(out, 0xc0, inner.len());
                out.extend_from_slice(&inner);
            }
        }
    }
}
