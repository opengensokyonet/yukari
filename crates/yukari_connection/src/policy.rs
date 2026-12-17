//! Address filtering, client address selection, and orchestrator
//! configuration policies.

use core::net::{IpAddr, SocketAddr};
use core::time::Duration;

use sakuya_var_int::VarInt;
use snafu::Snafu;
use yukari_wire::frame::pair_path::PairAddresses;
use yukari_wire::transport_parameter::MaxCandidateAddresses;

use crate::quota::ProbeQuotaConfig;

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

/// Selects the same-family `(entity, client)` [`PairAddresses`] for pairing.
///
/// Selection rules:
/// 1. `entity` and `local` must share an IP address family, and `entity` must
///    pass `filter`.
/// 2. If both `entity` and `local` are private and `local` passes `filter`,
///    select `client = local`.
/// 3. Otherwise pick the first same-family observation `E` in
///    `external_observations` passing `filter`.
/// 4. Otherwise fall back to `client = local` if `local` passes `filter`.
pub fn select_pair_addresses(
    entity: SocketAddr,
    local: SocketAddr,
    external_observations: &[SocketAddr],
    filter: &AddressFilterPolicy,
) -> Option<PairAddresses> {
    if !filter.is_allowed(entity) {
        return None;
    }

    match (entity, local) {
        (SocketAddr::V4(entity_v4), SocketAddr::V4(local_v4)) => {
            let client_v4 = if AddressFilterPolicy::is_private_ip(entity.ip())
                && AddressFilterPolicy::is_private_ip(local.ip())
                && filter.is_allowed(local)
            {
                local_v4
            } else if let Some(obs_v4) = external_observations.iter().find_map(|&obs| match obs {
                SocketAddr::V4(v4) if filter.is_allowed(obs) => Some(v4),
                _ => None,
            }) {
                obs_v4
            } else if filter.is_allowed(local) {
                local_v4
            } else {
                return None;
            };
            Some(PairAddresses::V4 {
                entity: entity_v4,
                client: client_v4,
            })
        }
        (SocketAddr::V6(entity_v6), SocketAddr::V6(local_v6)) => {
            let client_v6 = if AddressFilterPolicy::is_private_ip(entity.ip())
                && AddressFilterPolicy::is_private_ip(local.ip())
                && filter.is_allowed(local)
            {
                local_v6
            } else if let Some(obs_v6) = external_observations.iter().find_map(|&obs| match obs {
                SocketAddr::V6(v6) if filter.is_allowed(obs) => Some(v6),
                _ => None,
            }) {
                obs_v6
            } else if filter.is_allowed(local) {
                local_v6
            } else {
                return None;
            };
            Some(PairAddresses::V6 {
                entity: entity_v6,
                client: client_v6,
            })
        }
        _ => None,
    }
}

/// Failures when constructing an [`OrchestratorConfig`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
pub enum OrchestratorConfigError {
    /// Consent timeout was zero.
    #[snafu(display("consent_timeout must be greater than zero"))]
    ZeroConsentTimeout,
    /// Keepalive interval was zero.
    #[snafu(display("keepalive_interval must be greater than zero"))]
    ZeroKeepaliveInterval,
    /// Keepalive interval was not strictly shorter than consent timeout.
    #[snafu(display(
        "keepalive_interval ({keepalive_interval:?}) must be less than consent_timeout ({consent_timeout:?})"
    ))]
    KeepaliveNotLessThanConsent {
        /// Configured keepalive interval.
        keepalive_interval: Duration,
        /// Configured consent timeout.
        consent_timeout: Duration,
    },
    /// Network change debounce duration was zero.
    #[snafu(display("network_change_debounce must be greater than zero"))]
    ZeroNetworkChangeDebounce,
    /// Initial retry backoff duration was zero.
    #[snafu(display("retry_backoff_initial must be greater than zero"))]
    ZeroRetryBackoffInitial,
    /// Maximum retry backoff duration was zero.
    #[snafu(display("retry_backoff_max must be greater than zero"))]
    ZeroRetryBackoffMax,
    /// Initial retry backoff exceeded maximum retry backoff.
    #[snafu(display(
        "retry_backoff_initial ({initial:?}) must not exceed retry_backoff_max ({max:?})"
    ))]
    RetryBackoffInitialExceedsMax {
        /// Configured initial retry backoff.
        initial: Duration,
        /// Configured maximum retry backoff.
        max: Duration,
    },
}

/// Validated configuration for [`ClientOrchestrator`](crate::orchestrator::ClientOrchestrator).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OrchestratorConfig {
    max_candidate_addresses: MaxCandidateAddresses,
    quota: ProbeQuotaConfig,
    consent_timeout: Duration,
    keepalive_interval: Duration,
    network_change_debounce: Duration,
    retry_backoff_initial: Duration,
    retry_backoff_max: Duration,
    address_filter: AddressFilterPolicy,
}

impl OrchestratorConfig {
    /// Constructs and validates an [`OrchestratorConfig`].
    ///
    /// # Errors
    ///
    /// Returns [`OrchestratorConfigError`] if any duration is zero,
    /// `keepalive_interval >= consent_timeout`, or
    /// `retry_backoff_initial > retry_backoff_max`.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        max_candidate_addresses: MaxCandidateAddresses,
        quota: ProbeQuotaConfig,
        consent_timeout: Duration,
        keepalive_interval: Duration,
        network_change_debounce: Duration,
        retry_backoff_initial: Duration,
        retry_backoff_max: Duration,
        address_filter: AddressFilterPolicy,
    ) -> Result<Self, OrchestratorConfigError> {
        if consent_timeout.is_zero() {
            return Err(OrchestratorConfigError::ZeroConsentTimeout);
        }
        if keepalive_interval.is_zero() {
            return Err(OrchestratorConfigError::ZeroKeepaliveInterval);
        }
        if keepalive_interval >= consent_timeout {
            return Err(OrchestratorConfigError::KeepaliveNotLessThanConsent {
                keepalive_interval,
                consent_timeout,
            });
        }
        if network_change_debounce.is_zero() {
            return Err(OrchestratorConfigError::ZeroNetworkChangeDebounce);
        }
        if retry_backoff_initial.is_zero() {
            return Err(OrchestratorConfigError::ZeroRetryBackoffInitial);
        }
        if retry_backoff_max.is_zero() {
            return Err(OrchestratorConfigError::ZeroRetryBackoffMax);
        }
        if retry_backoff_initial > retry_backoff_max {
            return Err(OrchestratorConfigError::RetryBackoffInitialExceedsMax {
                initial: retry_backoff_initial,
                max: retry_backoff_max,
            });
        }
        Ok(Self {
            max_candidate_addresses,
            quota,
            consent_timeout,
            keepalive_interval,
            network_change_debounce,
            retry_backoff_initial,
            retry_backoff_max,
            address_filter,
        })
    }

    /// Standard Yukari orchestrator configuration:
    /// - `max_candidate_addresses = 16`
    /// - `quota = ProbeQuotaConfig::standard()`
    /// - `consent_timeout = 30s`
    /// - `keepalive_interval = 10s`
    /// - `network_change_debounce = 200ms`
    /// - `retry_backoff_initial = 2s`
    /// - `retry_backoff_max = 60s`
    /// - `address_filter = AddressFilterPolicy::default()`
    pub const fn standard() -> Self {
        let max_candidate_addresses = match MaxCandidateAddresses::new(VarInt::from_u32(16)) {
            Ok(limit) => limit,
            Err(_) => unreachable!(),
        };
        Self {
            max_candidate_addresses,
            quota: ProbeQuotaConfig::standard(),
            consent_timeout: Duration::from_secs(30),
            keepalive_interval: Duration::from_secs(10),
            network_change_debounce: Duration::from_millis(200),
            retry_backoff_initial: Duration::from_secs(2),
            retry_backoff_max: Duration::from_secs(60),
            address_filter: AddressFilterPolicy::new(true),
        }
    }

    /// Maximum candidate address slots advertised by the client.
    pub const fn max_candidate_addresses(&self) -> MaxCandidateAddresses {
        self.max_candidate_addresses
    }

    /// Probe quota token bucket configuration.
    pub const fn quota(&self) -> ProbeQuotaConfig {
        self.quota
    }

    /// Consent timeout without a new ACK before abandoning a direct path.
    pub const fn consent_timeout(&self) -> Duration {
        self.consent_timeout
    }

    /// Keepalive ping interval when no new ACK has arrived.
    pub const fn keepalive_interval(&self) -> Duration {
        self.keepalive_interval
    }

    /// Debounce window after a local network change event.
    pub const fn network_change_debounce(&self) -> Duration {
        self.network_change_debounce
    }

    /// Initial exponential retry backoff delay.
    pub const fn retry_backoff_initial(&self) -> Duration {
        self.retry_backoff_initial
    }

    /// Maximum exponential retry backoff delay.
    pub const fn retry_backoff_max(&self) -> Duration {
        self.retry_backoff_max
    }

    /// Address filter policy for candidate and client addresses.
    pub const fn address_filter(&self) -> AddressFilterPolicy {
        self.address_filter
    }
}

impl Default for OrchestratorConfig {
    fn default() -> Self {
        Self::standard()
    }
}

#[cfg(test)]
mod tests {
    use core::net::{IpAddr, SocketAddr};
    use core::time::Duration;

    use super::{
        AddressFilterPolicy, OrchestratorConfig, OrchestratorConfigError, select_pair_addresses,
    };
    use crate::quota::ProbeQuotaConfig;
    use sakuya_var_int::VarInt;
    use yukari_wire::frame::pair_path::PairAddresses;
    use yukari_wire::transport_parameter::MaxCandidateAddresses;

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
    fn select_pair_addresses_branches_and_family_checks() {
        let allow = AddressFilterPolicy::default();
        let public_only = AddressFilterPolicy::new(false);

        // 1. Both private -> select local L even when external observation exists.
        assert_eq!(
            select_pair_addresses(
                addr("192.168.1.10:5000"),
                addr("10.0.0.2:4000"),
                &[addr("1.1.1.1:4000")],
                &allow,
            ),
            Some(PairAddresses::V4 {
                entity: "192.168.1.10:5000".parse().unwrap(),
                client: "10.0.0.2:4000".parse().unwrap(),
            })
        );

        // 2. Public entity -> prefer same-family valid external observation E.
        assert_eq!(
            select_pair_addresses(
                addr("93.184.216.34:443"),
                addr("10.0.0.2:4000"),
                &[
                    addr("[2001:4860:4860::8888]:4000"), // wrong family
                    addr("127.0.0.1:4000"),              // filtered out
                    addr("8.8.8.8:4000"),                // chosen
                ],
                &public_only,
            ),
            Some(PairAddresses::V4 {
                entity: "93.184.216.34:443".parse().unwrap(),
                client: "8.8.8.8:4000".parse().unwrap(),
            })
        );

        // 3. No valid observation -> fall back to local L if allowed.
        assert_eq!(
            select_pair_addresses(
                addr("93.184.216.34:443"),
                addr("10.0.0.2:4000"),
                &[addr("127.0.0.1:4000")],
                &allow,
            ),
            Some(PairAddresses::V4 {
                entity: "93.184.216.34:443".parse().unwrap(),
                client: "10.0.0.2:4000".parse().unwrap(),
            })
        );
        // Same case with allow_private=false rejects local private fallback -> None.
        assert_eq!(
            select_pair_addresses(
                addr("93.184.216.34:443"),
                addr("10.0.0.2:4000"),
                &[],
                &public_only,
            ),
            None
        );

        // 4. Cross-family entity/local -> None.
        assert_eq!(
            select_pair_addresses(
                addr("93.184.216.34:443"),
                addr("[2001:4860:4860::8888]:4000"),
                &[addr("8.8.8.8:4000")],
                &allow,
            ),
            None
        );

        // 5. IPv6 path works symmetrically.
        assert_eq!(
            select_pair_addresses(
                addr("[2001:4860:4860::8888]:443"),
                addr("[fd00::1]:5000"),
                &[addr("[2606:4700:4700::1111]:5000")],
                &allow,
            ),
            Some(PairAddresses::V6 {
                entity: "[2001:4860:4860::8888]:443".parse().unwrap(),
                client: "[2606:4700:4700::1111]:5000".parse().unwrap(),
            })
        );
    }

    #[test]
    fn orchestrator_config_standard_and_validation() {
        let std_cfg = OrchestratorConfig::standard();
        assert_eq!(std_cfg.max_candidate_addresses().get(), VarInt::from(16u8));
        assert_eq!(std_cfg.consent_timeout(), Duration::from_secs(30));
        assert_eq!(std_cfg.keepalive_interval(), Duration::from_secs(10));
        assert_eq!(
            std_cfg.network_change_debounce(),
            Duration::from_millis(200)
        );
        assert_eq!(std_cfg.retry_backoff_initial(), Duration::from_secs(2));
        assert_eq!(std_cfg.retry_backoff_max(), Duration::from_secs(60));

        let lim = MaxCandidateAddresses::new(VarInt::from(16u8)).unwrap();
        let q = ProbeQuotaConfig::standard();
        let f = AddressFilterPolicy::default();

        assert_eq!(
            OrchestratorConfig::new(
                lim,
                q,
                Duration::ZERO,
                Duration::from_secs(10),
                Duration::from_millis(200),
                Duration::from_secs(2),
                Duration::from_secs(60),
                f,
            ),
            Err(OrchestratorConfigError::ZeroConsentTimeout)
        );
        assert_eq!(
            OrchestratorConfig::new(
                lim,
                q,
                Duration::from_secs(30),
                Duration::ZERO,
                Duration::from_millis(200),
                Duration::from_secs(2),
                Duration::from_secs(60),
                f,
            ),
            Err(OrchestratorConfigError::ZeroKeepaliveInterval)
        );
        assert_eq!(
            OrchestratorConfig::new(
                lim,
                q,
                Duration::from_secs(10),
                Duration::from_secs(10),
                Duration::from_millis(200),
                Duration::from_secs(2),
                Duration::from_secs(60),
                f,
            ),
            Err(OrchestratorConfigError::KeepaliveNotLessThanConsent {
                keepalive_interval: Duration::from_secs(10),
                consent_timeout: Duration::from_secs(10),
            })
        );
        assert_eq!(
            OrchestratorConfig::new(
                lim,
                q,
                Duration::from_secs(30),
                Duration::from_secs(10),
                Duration::ZERO,
                Duration::from_secs(2),
                Duration::from_secs(60),
                f,
            ),
            Err(OrchestratorConfigError::ZeroNetworkChangeDebounce)
        );
        assert_eq!(
            OrchestratorConfig::new(
                lim,
                q,
                Duration::from_secs(30),
                Duration::from_secs(10),
                Duration::from_millis(200),
                Duration::ZERO,
                Duration::from_secs(60),
                f,
            ),
            Err(OrchestratorConfigError::ZeroRetryBackoffInitial)
        );
        assert_eq!(
            OrchestratorConfig::new(
                lim,
                q,
                Duration::from_secs(30),
                Duration::from_secs(10),
                Duration::from_millis(200),
                Duration::from_secs(2),
                Duration::ZERO,
                f,
            ),
            Err(OrchestratorConfigError::ZeroRetryBackoffMax)
        );
        assert_eq!(
            OrchestratorConfig::new(
                lim,
                q,
                Duration::from_secs(30),
                Duration::from_secs(10),
                Duration::from_millis(200),
                Duration::from_secs(10),
                Duration::from_secs(5),
                f,
            ),
            Err(OrchestratorConfigError::RetryBackoffInitialExceedsMax {
                initial: Duration::from_secs(10),
                max: Duration::from_secs(5),
            })
        );
    }
}
