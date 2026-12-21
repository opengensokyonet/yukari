//! Address filtering for pairing and probing.

use core::net::{IpAddr, SocketAddr};

/// Policy controlling which socket addresses are eligible for Yukari pairing
/// and probing.
///
/// Unroutable addresses (port `0`, unspecified, loopback, multicast, IPv4
/// broadcast, link-local, IPv4-mapped IPv6, IPv4-compatible/all-zero prefix,
/// and reserved `240.0.0.0/4`) are always rejected. RFC 5737 / RFC 3849
/// documentation ranges remain allowed so deterministic in-memory network tests
/// can use them as simulated public addresses. Private/CGNAT/ULA addresses are
/// permitted by default and rejected when `allow_private` is `false`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AddressFilterPolicy {
    allow_private: bool,
}

impl Default for AddressFilterPolicy {
    fn default() -> Self {
        Self {
            allow_private: true,
        }
    }
}

impl AddressFilterPolicy {
    /// Creates an address filter policy with explicit `allow_private` control.
    pub const fn new(allow_private: bool) -> Self {
        Self { allow_private }
    }

    /// Returns whether private/CGNAT/ULA addresses are allowed.
    pub const fn allow_private(&self) -> bool {
        self.allow_private
    }

    /// Returns `true` if `ip` is RFC 1918 private, CGNAT (`100.64.0.0/10`), or
    /// IPv6 ULA (`fc00::/7`).
    pub const fn is_private_ip(ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => {
                let o = v4.octets();
                let is_rfc1918 = o[0] == 10
                    || (o[0] == 172 && o[1] >= 16 && o[1] <= 31)
                    || (o[0] == 192 && o[1] == 168);
                let is_cgnat = o[0] == 100 && (o[1] & 0b1100_0000) == 64;
                is_rfc1918 || is_cgnat
            }
            IpAddr::V6(v6) => (v6.segments()[0] & 0xfe00) == 0xfc00,
        }
    }

    /// Returns `true` if `addr` passes all filtering rules.
    pub const fn is_allowed(&self, addr: SocketAddr) -> bool {
        if addr.port() == 0 {
            return false;
        }
        match addr.ip() {
            IpAddr::V4(v4) => {
                let o = v4.octets();
                // 0.0.0.0/8 ("this network", includes 0.0.0.0)
                if o[0] == 0 {
                    return false;
                }
                if v4.is_loopback() || v4.is_multicast() || v4.is_broadcast() || v4.is_link_local()
                {
                    return false;
                }
                // 240.0.0.0/4 reserved for future use (includes broadcast)
                if o[0] >= 240 {
                    return false;
                }
                if !self.allow_private && Self::is_private_ip(IpAddr::V4(v4)) {
                    return false;
                }
                true
            }
            IpAddr::V6(v6) => {
                let s = v6.segments();
                if v6.is_unspecified() || v6.is_loopback() || v6.is_multicast() {
                    return false;
                }
                // fe80::/10 link-local
                if (s[0] & 0xffc0) == 0xfe80 {
                    return false;
                }
                // ::ffff:0:0/96 IPv4-mapped IPv6
                if s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0xffff {
                    return false;
                }
                // ::/96 deprecated IPv4-compatible / all-zero prefix
                if s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0 {
                    return false;
                }
                if !self.allow_private && Self::is_private_ip(IpAddr::V6(v6)) {
                    return false;
                }
                true
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::AddressFilterPolicy;
    use core::net::{IpAddr, SocketAddr};

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn address_filter_always_rejects_unroutable_and_toggles_private() {
        let allow = AddressFilterPolicy::default();
        assert!(allow.allow_private());
        let public_only = AddressFilterPolicy::new(false);

        let always_rejected = [
            "1.1.1.1:0",
            "[2001:4860:4860::8888]:0",
            "0.0.0.0:443",
            "0.1.2.3:443",
            "[::]:443",
            "127.0.0.1:443",
            "[::1]:443",
            "224.0.0.1:443",
            "[ff02::1]:443",
            "255.255.255.255:443",
            "240.0.0.1:443",
            "169.254.1.1:443",
            "[fe80::1]:443",
            "[::ffff:192.0.2.1]:443",
            "[::ffff:1.1.1.1]:443",
        ];
        for s in always_rejected {
            let a = addr(s);
            assert!(!allow.is_allowed(a), "expected reject for {s}");
            assert!(!public_only.is_allowed(a), "expected reject for {s}");
        }

        // RFC 5737 / RFC 3849 test ranges remain allowed for in-memory network tests.
        for s in [
            "192.0.2.1:443",
            "198.51.100.1:443",
            "203.0.113.1:443",
            "[2001:db8::1]:443",
        ] {
            let a = addr(s);
            assert!(allow.is_allowed(a), "expected allow for {s}");
            assert!(public_only.is_allowed(a), "expected allow for {s}");
        }

        let private = [
            "10.0.0.1:443",
            "172.16.0.1:443",
            "172.31.255.1:443",
            "192.168.1.1:443",
            "100.64.0.1:443",
            "100.127.255.254:443",
            "[fc00::1]:443",
            "[fd12:3456:789a::1]:443",
        ];
        for s in private {
            let a = addr(s);
            assert!(AddressFilterPolicy::is_private_ip(a.ip()));
            assert!(allow.is_allowed(a), "expected allow_private=true for {s}");
            assert!(
                !public_only.is_allowed(a),
                "expected allow_private=false reject for {s}"
            );
        }

        let public = [
            "1.1.1.1:443",
            "93.184.216.34:443",
            "[2001:4860:4860::8888]:443",
        ];
        for s in public {
            let a = addr(s);
            assert!(!AddressFilterPolicy::is_private_ip(a.ip()));
            assert!(allow.is_allowed(a));
            assert!(public_only.is_allowed(a));
        }
        assert!(!AddressFilterPolicy::is_private_ip(
            "100.63.255.255".parse::<IpAddr>().unwrap()
        ));
        assert!(!AddressFilterPolicy::is_private_ip(
            "100.128.0.0".parse::<IpAddr>().unwrap()
        ));
    }
}
