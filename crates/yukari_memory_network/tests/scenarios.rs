//! Scenarios of the network in memory, each in a file of its own.

mod common;

mod scenarios {
    pub mod steps;

    mod binding_ends;
    mod contracts;
    mod determinism;
    mod external_address;
    mod external_address_source;
    mod filtering;
    mod firewall_v6;
    mod forwarder;
    mod hairpin;
    mod hole_punching;
    mod impairment;
    mod link_accept;
    mod link_connect;
    mod link_determinism;
    mod link_ends;
    mod link_nat;
    mod mapping;
    mod nested_nat;
    mod network_changes;
    mod port_assignment;
    mod routing;
    mod same_nat;
    mod timed_hops;
    mod timeout;
}
