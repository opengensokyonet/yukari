//! Reading a [`SocketAddr`] out of a link's local-endpoint type.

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

impl LocalSocketAddr for SocketAddr {
    fn as_socket_addr(&self) -> Option<SocketAddr> {
        Some(*self)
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

for_sum_shapes!(local_socket_addr_sum);

#[cfg(test)]
mod tests {
    use nitori_hetero::sum::{Sum1, Sum2};

    use super::*;

    #[test]
    fn a_socket_addr_is_read_out_of_sums() {
        let addr: SocketAddr = "198.51.100.1:443".parse().unwrap();

        assert_eq!(addr.as_socket_addr(), Some(addr));

        let sum1: Sum1<SocketAddr> = Sum1::V0(addr);
        assert_eq!(sum1.as_socket_addr(), Some(addr));

        let sum2_v1: Sum2<SocketAddr, SocketAddr> = Sum2::V1(addr);
        assert_eq!(sum2_v1.as_socket_addr(), Some(addr));
    }
}
