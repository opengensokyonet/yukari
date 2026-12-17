//! Reachability kinds of advertised candidate addresses.

/// How a candidate address is expected to be reachable.
///
/// Encoded in bits `2..=1` of `CANDIDATE_ADDRESS` Frame Type values
/// (`C(00)..=C(05)`): `Relay = 0b00`, `Open = 0b01`, `Punch = 0b10`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Reachability {
    /// A relay-assisted candidate address (`0b00`, types `C(00)`/`C(01)`).
    Relay,
    /// A directly reachable open candidate address (`0b01`, types `C(02)`/`C(03)`).
    Open,
    /// A NAT hole-punching candidate address (`0b10`, types `C(04)`/`C(05)`).
    Punch,
}

impl Reachability {
    /// The 2-bit wire encoding (`0b00`, `0b01`, or `0b10`).
    pub(crate) const fn bits(self) -> u8 {
        match self {
            Self::Relay => 0b00,
            Self::Open => 0b01,
            Self::Punch => 0b10,
        }
    }

    /// Decodes a 2-bit reachability value, returning `None` for reserved `0b11`.
    pub(crate) const fn from_bits(bits: u8) -> Option<Self> {
        match bits {
            0b00 => Some(Self::Relay),
            0b01 => Some(Self::Open),
            0b10 => Some(Self::Punch),
            _ => None,
        }
    }
}
