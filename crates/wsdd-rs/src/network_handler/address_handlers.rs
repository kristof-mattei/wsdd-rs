use std::net::IpAddr;

use hashbrown::{HashMap, HashSet};

use crate::network_address::NetworkAddress;

/// Handlers by address and interface index. The kernel keeps one IPv4 address with several prefix lengths as separate entries, so a handler lives until the last entry of its address is deleted.
pub(crate) struct AddressHandlers<H> {
    handled: HashMap<(IpAddr, u32), Handled<H>>,
}

struct Handled<H> {
    prefix_lengths: HashSet<u8>,
    handler: H,
}

fn key(network_address: &NetworkAddress) -> (IpAddr, u32) {
    (
        network_address.address.addr(),
        network_address.interface.index(),
    )
}

impl<H> Default for AddressHandlers<H> {
    fn default() -> Self {
        Self {
            handled: HashMap::new(),
        }
    }
}

impl<H> AddressHandlers<H> {
    /// Adds the entry's prefix length to the handler of its address, `false` when that address has no handler yet.
    pub(crate) fn add_prefix_if_handled(&mut self, network_address: &NetworkAddress) -> bool {
        let Some(handled) = self.handled.get_mut(&key(network_address)) else {
            return false;
        };

        handled
            .prefix_lengths
            .insert(network_address.address.prefix_len());

        true
    }

    pub(crate) fn insert(&mut self, network_address: &NetworkAddress, handler: H) {
        self.handled.insert(
            key(network_address),
            Handled {
                prefix_lengths: HashSet::from([network_address.address.prefix_len()]),
                handler,
            },
        );
    }

    /// Removes the prefix length. Returns the handler when no other prefix length of its address remains.
    pub(crate) fn remove_prefix(&mut self, network_address: &NetworkAddress) -> Option<H> {
        let key = key(network_address);

        let handled = self.handled.get_mut(&key)?;

        handled
            .prefix_lengths
            .remove(&network_address.address.prefix_len());

        if !handled.prefix_lengths.is_empty() {
            return None;
        }

        self.handled.remove(&key).map(|handled| handled.handler)
    }

    pub(crate) fn remove_on_interface(&mut self, index: u32) -> impl Iterator<Item = H> {
        self.handled
            .extract_if(move |&(_, handled_index), _| handled_index == index)
            .map(|(_, handled)| handled.handler)
    }

    /// Returns whether an address on the interface with `index` has a handler.
    pub(crate) fn has_interface(&self, index: u32) -> bool {
        self.handled
            .keys()
            .any(|&(_, handled_index)| handled_index == index)
    }

    pub(crate) fn handlers(&self) -> impl Iterator<Item = &H> {
        self.handled.values().map(|handled| &handled.handler)
    }

    pub(crate) fn drain(&mut self) -> impl Iterator<Item = H> {
        self.handled.drain().map(|(_, handled)| handled.handler)
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::sync::Arc;

    use ipnet::Ipv4Net;
    use libc::RT_SCOPE_SITE;
    use pretty_assertions::assert_eq;

    use crate::network_address::NetworkAddress;
    use crate::network_handler::address_handlers::AddressHandlers;
    use crate::network_interface::NetworkInterface;

    fn network_address(interface: &str, index: u32, prefix_length: u8) -> NetworkAddress {
        NetworkAddress::new(
            Ipv4Net::new(Ipv4Addr::new(10, 9, 9, 9), prefix_length)
                .unwrap()
                .into(),
            Arc::new(NetworkInterface::new_with_index(
                interface,
                RT_SCOPE_SITE,
                index,
            )),
        )
    }

    #[test]
    fn address_without_handler_is_not_recorded() {
        let mut handlers = AddressHandlers::<&str>::default();

        assert!(!handlers.add_prefix_if_handled(&network_address("eth0", 5, 24)));
    }

    #[test]
    fn second_prefix_of_an_address_uses_its_handler() {
        let mut handlers = AddressHandlers::default();

        handlers.insert(&network_address("eth0", 5, 24), "handler");

        assert!(handlers.add_prefix_if_handled(&network_address("eth0", 5, 16)));
        assert_eq!(handlers.handlers().collect::<Vec<_>>(), [&"handler"]);
    }

    #[test]
    fn interface_has_a_handler_until_its_last_address_is_removed() {
        let mut handlers = AddressHandlers::default();

        let first = network_address("eth0", 5, 24);
        let second = NetworkAddress::new(
            Ipv4Net::new(Ipv4Addr::new(10, 9, 9, 10), 24)
                .unwrap()
                .into(),
            Arc::clone(&first.interface),
        );

        handlers.insert(&first, "first");
        handlers.insert(&second, "second");

        assert_eq!(handlers.remove_prefix(&first), Some("first"));
        assert!(handlers.has_interface(5));

        assert_eq!(handlers.remove_prefix(&second), Some("second"));
        assert!(!handlers.has_interface(5));
    }

    #[test]
    fn same_address_on_another_interface_has_its_own_handler() {
        let mut handlers = AddressHandlers::default();

        handlers.insert(&network_address("eth0", 5, 24), "handler");

        assert!(!handlers.add_prefix_if_handled(&network_address("eth1", 6, 24)));
    }

    #[test]
    fn handler_stays_while_another_prefix_of_its_address_remains() {
        let mut handlers = AddressHandlers::default();

        handlers.insert(&network_address("eth0", 5, 24), "handler");
        handlers.add_prefix_if_handled(&network_address("eth0", 5, 16));

        assert_eq!(
            handlers.remove_prefix(&network_address("eth0", 5, 16)),
            None
        );
        assert_eq!(
            handlers.remove_prefix(&network_address("eth0", 5, 24)),
            Some("handler")
        );
        assert_eq!(handlers.handlers().count(), 0);
    }

    #[test]
    fn deleting_an_unrecorded_prefix_keeps_the_handler() {
        let mut handlers = AddressHandlers::default();

        handlers.insert(&network_address("eth0", 5, 24), "handler");

        assert_eq!(handlers.remove_prefix(&network_address("eth0", 5, 8)), None);
        assert_eq!(handlers.handlers().collect::<Vec<_>>(), [&"handler"]);
    }

    #[test]
    fn removing_on_an_interface_returns_only_its_handlers() {
        let mut handlers = AddressHandlers::default();

        handlers.insert(&network_address("eth0", 5, 24), "on eth0");
        handlers.insert(&network_address("eth1", 6, 24), "on eth1");

        assert_eq!(
            handlers.remove_on_interface(5).collect::<Vec<_>>(),
            ["on eth0"]
        );
        assert_eq!(handlers.handlers().collect::<Vec<_>>(), [&"on eth1"]);
    }
}
