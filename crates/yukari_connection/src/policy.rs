//! Address filtering for pairing and probing.

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// Policy controlling which socket addresses are eligible for Yukari pairing
/// and probing.
///
/// Unroutable addresses (port `0`, unspecified, loopback, multicast, IPv4
/// broadcast, link-local, IPv4-mapped IPv6 `::ffff:0:0/96`, SIIT IPv4-translated
/// `::ffff:0:0:0/96`, deprecated IPv4-compatible `::/96`, deprecated site-local
/// `fec0::/10`, discard-only `100::/64`, and reserved `240.0.0.0/4`) are always
/// rejected. Addresses with standardized embedded IPv4 prefixes—RFC 6052
/// well-known NAT64 (`64:ff9b::/96`), RFC 3056 6to4 (`2002::/16`), and
/// RFC 4380 Teredo (`2001:0000::/32`, checking both the bitwise-inverted client
/// IPv4 and the server IPv4)—are evaluated against the embedded IPv4 address
/// using the same rules, so public targets (such as `[64:ff9b::1.1.1.1]`)
/// remain allowed while embedded loopback, link-local, or private targets are
/// filtered accordingly. Note that RFC 6052 operator-chosen Network-Specific
/// Prefixes (NSP) cannot be identified from the IPv6 address alone and are not
/// recognized by this policy; RFC 8215 local-use NAT64 (`64:ff9b:1::/48`) has
/// deployment-defined IPv4 placement and is classified as private as a whole.
/// RFC 5737 / RFC 3849 documentation ranges remain allowed so deterministic
/// in-memory network tests can use them as simulated public addresses.
/// Private/CGNAT/ULA addresses (including `64:ff9b:1::/48` and well-known
/// NAT64 / 6to4 / Teredo embedding private/CGNAT IPv4) are permitted by default
/// and rejected when `allow_private` is `false`.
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

    const fn is_private_v4(v4: Ipv4Addr) -> bool {
        let o = v4.octets();
        let is_rfc1918 =
            o[0] == 10 || (o[0] == 172 && o[1] >= 16 && o[1] <= 31) || (o[0] == 192 && o[1] == 168);
        let is_cgnat = o[0] == 100 && (o[1] & 0b1100_0000) == 64;
        is_rfc1918 || is_cgnat
    }

    pub(crate) const fn ipv4_mapped_embedded_v4(v6: Ipv6Addr) -> Option<Ipv4Addr> {
        let s = v6.segments();
        if s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0xffff {
            let o = v6.octets();
            Some(Ipv4Addr::new(o[12], o[13], o[14], o[15]))
        } else {
            None
        }
    }

    pub(crate) const fn nat64_well_known_embedded_v4(v6: Ipv6Addr) -> Option<Ipv4Addr> {
        let s = v6.segments();
        if s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0 {
            let o = v6.octets();
            Some(Ipv4Addr::new(o[12], o[13], o[14], o[15]))
        } else {
            None
        }
    }

    pub(crate) const fn six_to_four_embedded_v4(v6: Ipv6Addr) -> Option<Ipv4Addr> {
        let s = v6.segments();
        if s[0] == 0x2002 {
            let o = v6.octets();
            Some(Ipv4Addr::new(o[2], o[3], o[4], o[5]))
        } else {
            None
        }
    }

    pub(crate) const fn teredo_embedded_v4(v6: Ipv6Addr) -> Option<(Ipv4Addr, Ipv4Addr)> {
        let s = v6.segments();
        if s[0] == 0x2001 && s[1] == 0 {
            let o = v6.octets();
            let server = Ipv4Addr::new(o[4], o[5], o[6], o[7]);
            // RFC 4380 §4 stores the Teredo client IPv4 address bitwise inverted.
            let client = Ipv4Addr::new(!o[12], !o[13], !o[14], !o[15]);
            Some((server, client))
        } else {
            None
        }
    }

    /// Extracts the embedded destination IPv4 host from standardized IPv4-in-IPv6
    /// prefixes: IPv4-mapped (`::ffff:0:0/96`), RFC 6052 well-known NAT64
    /// (`64:ff9b::/96`), RFC 3056 6to4 (`2002::/16`), and RFC 4380 Teredo
    /// (`2001:0000::/32`, returning the bitwise-inverted client IPv4).
    pub(crate) const fn embedded_ipv4_target(v6: Ipv6Addr) -> Option<Ipv4Addr> {
        if let Some(v4) = Self::ipv4_mapped_embedded_v4(v6) {
            return Some(v4);
        }
        if let Some(v4) = Self::nat64_well_known_embedded_v4(v6) {
            return Some(v4);
        }
        if let Some(v4) = Self::six_to_four_embedded_v4(v6) {
            return Some(v4);
        }
        if let Some((_, client)) = Self::teredo_embedded_v4(v6) {
            return Some(client);
        }
        None
    }

    const fn is_allowed_v4(&self, v4: Ipv4Addr) -> bool {
        let o = v4.octets();
        // 0.0.0.0/8 ("this network", includes 0.0.0.0)
        if o[0] == 0 {
            return false;
        }
        if v4.is_loopback() || v4.is_multicast() || v4.is_broadcast() || v4.is_link_local() {
            return false;
        }
        // 240.0.0.0/4 reserved for future use (includes broadcast)
        if o[0] >= 240 {
            return false;
        }
        self.allow_private || !Self::is_private_v4(v4)
    }

    /// Returns `true` if `ip` is RFC 1918 private, CGNAT (`100.64.0.0/10`),
    /// IPv6 ULA (`fc00::/7`), RFC 8215 local-use NAT64 (`64:ff9b:1::/48`), or
    /// RFC 6052 well-known NAT64 (`64:ff9b::/96`), RFC 3056 6to4 (`2002::/16`),
    /// or RFC 4380 Teredo (`2001:0000::/32`) embedding a private/CGNAT IPv4
    /// address.
    pub const fn is_private_ip(ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => Self::is_private_v4(v4),
            IpAddr::V6(v6) => {
                let s = v6.segments();
                if (s[0] & 0xfe00) == 0xfc00 {
                    return true;
                }
                // 64:ff9b:1::/48 local-use NAT64 prefix (RFC 8215)
                if s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0x0001 {
                    return true;
                }
                if let Some(v4) = Self::nat64_well_known_embedded_v4(v6) {
                    return Self::is_private_v4(v4);
                }
                if let Some(v4) = Self::six_to_four_embedded_v4(v6) {
                    return Self::is_private_v4(v4);
                }
                if let Some((server, client)) = Self::teredo_embedded_v4(v6) {
                    return Self::is_private_v4(client) || Self::is_private_v4(server);
                }
                false
            }
        }
    }

    /// Returns `true` if `addr` passes all filtering rules.
    pub const fn is_allowed(&self, addr: SocketAddr) -> bool {
        if addr.port() == 0 {
            return false;
        }
        match addr.ip() {
            IpAddr::V4(v4) => self.is_allowed_v4(v4),
            IpAddr::V6(v6) => {
                let s = v6.segments();
                if v6.is_unspecified() || v6.is_loopback() || v6.is_multicast() {
                    return false;
                }
                // fe80::/10 link-local
                if (s[0] & 0xffc0) == 0xfe80 {
                    return false;
                }
                // fec0::/10 deprecated site-local (RFC 3879)
                if (s[0] & 0xffc0) == 0xfec0 {
                    return false;
                }
                // 100::/64 discard-only prefix (RFC 6666)
                if s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0 {
                    return false;
                }
                // ::ffff:0:0/96 IPv4-mapped IPv6
                if Self::ipv4_mapped_embedded_v4(v6).is_some() {
                    return false;
                }
                // ::ffff:0:0:0/96 SIIT IPv4-translated (RFC 2765)
                if s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0xffff && s[5] == 0 {
                    return false;
                }
                // ::/96 deprecated IPv4-compatible / all-zero prefix
                if s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0 {
                    return false;
                }
                // 64:ff9b::/96 well-known NAT64 prefix (RFC 6052): evaluate embedded IPv4
                if let Some(v4) = Self::nat64_well_known_embedded_v4(v6) {
                    return self.is_allowed_v4(v4);
                }
                // 2002::/16 6to4 prefix (RFC 3056): evaluate embedded IPv4
                if let Some(v4) = Self::six_to_four_embedded_v4(v6) {
                    return self.is_allowed_v4(v4);
                }
                // 2001:0000::/32 Teredo prefix (RFC 4380): evaluate embedded server and client IPv4
                if let Some((server, client)) = Self::teredo_embedded_v4(v6) {
                    return self.is_allowed_v4(client) && self.is_allowed_v4(server);
                }
                self.allow_private || !Self::is_private_ip(IpAddr::V6(v6))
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

    #[test]
    fn address_filter_handles_nat64_siit_site_local_and_discard_prefixes() {
        let allow = AddressFilterPolicy::default();
        let public_only = AddressFilterPolicy::new(false);

        // Always rejected regardless of allow_private:
        // - RFC 6052 NAT64 well-known prefix embedding unroutable IPv4
        // - RFC 2765 SIIT IPv4-translated ::ffff:0:0:0/96
        // - RFC 3879 deprecated site-local fec0::/10
        // - RFC 6666 discard-only 100::/64
        for s in [
            "[64:ff9b::0.0.0.0]:443",
            "[64:ff9b::127.0.0.1]:443",
            "[64:ff9b::169.254.169.254]:443",
            "[64:ff9b::224.0.0.1]:443",
            "[64:ff9b::255.255.255.255]:443",
            "[64:ff9b::240.0.0.1]:443",
            "[::ffff:0:127.0.0.1]:443",
            "[::ffff:0:1.1.1.1]:443",
            "[fec0::1]:443",
            "[feff::1]:443",
            "[100::1]:443",
            "[100::ffff:ffff]:443",
        ] {
            let a = addr(s);
            assert!(!allow.is_allowed(a), "expected always reject for {s}");
            assert!(!public_only.is_allowed(a), "expected always reject for {s}");
        }

        // Private-scoped NAT64 addresses (RFC 6052 + private/CGNAT IPv4, RFC 8215 64:ff9b:1::/48)
        for s in [
            "[64:ff9b::10.0.0.1]:443",
            "[64:ff9b::172.16.0.1]:443",
            "[64:ff9b::192.168.1.1]:443",
            "[64:ff9b::100.64.0.1]:443",
            "[64:ff9b:1::10.0.0.1]:443",
            "[64:ff9b:1::1.1.1.1]:443",
        ] {
            let a = addr(s);
            assert!(
                AddressFilterPolicy::is_private_ip(a.ip()),
                "expected is_private_ip for {s}"
            );
            assert!(allow.is_allowed(a), "expected allow_private=true for {s}");
            assert!(
                !public_only.is_allowed(a),
                "expected allow_private=false reject for {s}"
            );
        }

        // Legitimate public NAT64 well-known prefix addresses MUST stay allowed.
        for s in [
            "[64:ff9b::1.1.1.1]:443",
            "[64:ff9b::93.184.216.34]:443",
            "[64:ff9b::192.0.2.1]:443",
        ] {
            let a = addr(s);
            assert!(
                !AddressFilterPolicy::is_private_ip(a.ip()),
                "expected public NAT64 not private for {s}"
            );
            assert!(allow.is_allowed(a), "expected allow for public NAT64 {s}");
            assert!(
                public_only.is_allowed(a),
                "expected allow_private=false to keep public NAT64 {s}"
            );
        }
    }

    #[test]
    fn address_filter_handles_6to4_and_teredo_embedded_ipv4() {
        let allow = AddressFilterPolicy::default();
        let public_only = AddressFilterPolicy::new(false);

        // Always rejected regardless of allow_private:
        // - 6to4 (2002::/16, RFC 3056) embedding unroutable IPv4 in bytes 2..6
        // - Teredo (2001:0000::/32, RFC 4380) embedding unroutable client IPv4
        //   (bitwise-inverted in bytes 12..16) or unroutable server IPv4 (bytes 4..8)
        for s in [
            "[2002:0000:0001::1]:443",                    // 6to4 0.0.0.1
            "[2002:7f00:0001::1]:443",                    // 6to4 127.0.0.1
            "[2002:a9fe:a9fe::1]:443",                    // 6to4 169.254.169.254
            "[2002:e000:0001::1]:443",                    // 6to4 224.0.0.1
            "[2002:f000:0001::1]:443",                    // 6to4 240.0.0.1
            "[2001:0:4136:e378:8000:63bf:80ff:fffe]:443", // Teredo client ~127.0.0.1
            "[2001:0:4136:e378:8000:63bf:5601:5601]:443", // Teredo client ~169.254.169.254
            "[2001:0:4136:e378:8000:63bf:ffff:ffff]:443", // Teredo client ~0.0.0.0
            "[2001:0:7f00:0001:8000:63bf:fefe:fefe]:443", // Teredo server 127.0.0.1
        ] {
            let a = addr(s);
            assert!(!allow.is_allowed(a), "expected always reject for {s}");
            assert!(!public_only.is_allowed(a), "expected always reject for {s}");
        }

        // Private-scoped 6to4 and Teredo addresses (RFC 1918 / CGNAT embedded IPv4)
        for s in [
            "[2002:0a00:0001::1]:443",                    // 6to4 10.0.0.1
            "[2002:ac10:0001::1]:443",                    // 6to4 172.16.0.1
            "[2002:c0a8:0101::1]:443",                    // 6to4 192.168.1.1
            "[2002:6440:0001::1]:443",                    // 6to4 100.64.0.1
            "[2001:0:4136:e378:8000:63bf:f5ff:fffe]:443", // Teredo client ~10.0.0.1
            "[2001:0:4136:e378:8000:63bf:3f57:fefe]:443", // Teredo client ~192.168.1.1
            "[2001:0:0a00:0001:8000:63bf:fefe:fefe]:443", // Teredo server 10.0.0.1
        ] {
            let a = addr(s);
            assert!(
                AddressFilterPolicy::is_private_ip(a.ip()),
                "expected is_private_ip for {s}"
            );
            assert!(allow.is_allowed(a), "expected allow_private=true for {s}");
            assert!(
                !public_only.is_allowed(a),
                "expected allow_private=false reject for {s}"
            );
        }

        // Legitimate public 6to4 and Teredo addresses MUST stay allowed.
        for s in [
            "[2002:0101:0101::1]:443",                    // 6to4 1.1.1.1
            "[2002:c000:0201::1]:443",                    // 6to4 192.0.2.1
            "[2001:0:4136:e378:8000:63bf:fefe:fefe]:443", // Teredo server 65.54.227.120, client ~1.1.1.1
        ] {
            let a = addr(s);
            assert!(
                !AddressFilterPolicy::is_private_ip(a.ip()),
                "expected public 6to4/Teredo not private for {s}"
            );
            assert!(allow.is_allowed(a), "expected allow for public {s}");
            assert!(
                public_only.is_allowed(a),
                "expected allow_private=false to keep public {s}"
            );
        }
    }
}
