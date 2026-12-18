//! Conversions between link local-endpoint types and [`SocketAddr`].

use core::net::SocketAddr;

use nitori_hetero::{
    for_sum_shapes,
    sum::{FullSum, Sum0},
};

/// Extracts a [`SocketAddr`] from a link's local-endpoint type.
pub trait LocalSocketAddr {
    /// Returns the underlying [`SocketAddr`], if this endpoint carries one.
    fn as_socket_addr(&self) -> Option<SocketAddr>;
}

/// Constructs a link's local-endpoint type from a [`SocketAddr`].
///
/// The blanket `SumN` implementations always construct the first variant `V0`,
/// which matches `sakuya_endpoint_v1` default single-link compositions; custom
/// multi-branch link types should implement `FromSocketAddr` manually if another
/// branch should be selected.
pub trait FromSocketAddr {
    /// Wraps `addr` into this local-endpoint representation.
    fn from_socket_addr(addr: SocketAddr) -> Self;
}

impl LocalSocketAddr for SocketAddr {
    fn as_socket_addr(&self) -> Option<SocketAddr> {
        Some(*self)
    }
}

impl FromSocketAddr for SocketAddr {
    fn from_socket_addr(addr: SocketAddr) -> Self {
        addr
    }
}

impl LocalSocketAddr for Sum0 {
    fn as_socket_addr(&self) -> Option<SocketAddr> {
        match *self {}
    }
}

macro_rules! local_socket_addr_sum {
    (empty $empty:path) => {};
    (segment $krate:ident::sum::$sum:ident; $r:ident Next;
     ($first:ident $first_value:ident $first_variant:ident) $(($member:ident $value:ident $variant:ident))*) => {
        impl<$first: LocalSocketAddr, $($member: LocalSocketAddr,)* $r: FullSum + LocalSocketAddr>
            LocalSocketAddr for $krate::sum::$sum<$first, $($member,)* $r>
        {
            fn as_socket_addr(&self) -> Option<SocketAddr> {
                match self {
                    Self::$first_variant(inner) => inner.as_socket_addr(),
                    $(Self::$variant(inner) => inner.as_socket_addr(),)*
                    Self::Next(tail) => tail.as_socket_addr(),
                }
            }
        }
    };
}

macro_rules! from_socket_addr_sum {
    (empty $empty:path) => {};
    (segment $krate:ident::sum::$sum:ident; $r:ident Next;
     ($first:ident $first_value:ident $first_variant:ident) $(($member:ident $value:ident $variant:ident))*) => {
        impl<$first: FromSocketAddr, $($member,)* $r: FullSum>
            FromSocketAddr for $krate::sum::$sum<$first, $($member,)* $r>
        {
            fn from_socket_addr(addr: SocketAddr) -> Self {
                Self::$first_variant($first::from_socket_addr(addr))
            }
        }
    };
}

for_sum_shapes!(local_socket_addr_sum);
for_sum_shapes!(from_socket_addr_sum);

#[cfg(test)]
mod tests {
    use nitori_hetero::sum::{Sum1, Sum2};

    use super::*;

    #[test]
    fn socket_addr_and_sum_round_trip() {
        let addr: SocketAddr = "198.51.100.1:443".parse().unwrap();

        let direct = SocketAddr::from_socket_addr(addr);
        assert_eq!(direct.as_socket_addr(), Some(addr));

        let sum1: Sum1<SocketAddr> = Sum1::from_socket_addr(addr);
        assert_eq!(sum1, Sum1::V0(addr));
        assert_eq!(sum1.as_socket_addr(), Some(addr));

        let sum2_v1: Sum2<SocketAddr, SocketAddr> = Sum2::V1(addr);
        assert_eq!(sum2_v1.as_socket_addr(), Some(addr));
    }
}
