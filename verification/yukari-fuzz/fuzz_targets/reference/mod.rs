//! The variable-length integers and octet strings of RFC 9000, decoded for
//! the reference decoders of both targets without the code under test.

/// The first code point of the extension: `0x79756b617269XX` with version 0
/// (wire format §9).
pub const CODE_POINTS: u64 = 0x0079_756b_6172_6900;

/// Takes `len` octets off the front of `input`, or `None` if it is shorter.
pub fn take<'a>(input: &mut &'a [u8], len: usize) -> Option<&'a [u8]> {
    let (taken, rest) = input.split_at_checked(len)?;
    *input = rest;
    Some(taken)
}

/// A variable-length integer (RFC 9000 §16) as its value and the number of
/// octets that encode it; `None`, with nothing taken, if `input` ends in it.
pub fn var_int(input: &mut &[u8]) -> Option<(u64, usize)> {
    let width = 1 << (input.first()? >> 6);
    let octets = take(input, width)?;
    let value = octets
        .iter()
        .skip(1)
        .fold(u64::from(octets[0] & 0x3f), |value, &octet| {
            value << 8 | u64::from(octet)
        });
    Some((value, width))
}

/// The number of octets of the shortest encoding of `value`.
pub fn shortest_width(value: u64) -> usize {
    match value {
        0..0x40 => 1,
        0x40..0x4000 => 2,
        0x4000..0x4000_0000 => 4,
        _ => 8,
    }
}

/// Appends the shortest encoding of `value`, which is below `2^62`.
pub fn put_var_int(out: &mut Vec<u8>, value: u64) {
    let width = shortest_width(value);
    let mut octets = value.to_be_bytes();
    let start = 8 - width;
    octets[start] |= (width.trailing_zeros() as u8) << 6;
    out.extend_from_slice(&octets[start..]);
}
