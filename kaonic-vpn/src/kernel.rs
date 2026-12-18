//! Networks this node already reaches through other interfaces, read from
//! `/proc/net/route`. Peers may not advertise these.

use std::net::Ipv4Addr;

use crate::ip::Cidr;

/// Routes in `/proc/net/route` text, except those on `skip` and the default route.
pub fn parse_routes(text: &str, skip: &str) -> Vec<Cidr> {
    parse_all(text).into_iter().filter(|route| route.interface != skip && route.prefix.prefix_len() > 0).map(|route| route.prefix).collect()
}

/// One line of `/proc/net/route`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Route {
    pub interface: String,
    /// `0.0.0.0/0` for the default route.
    pub prefix: Cidr,
    /// Directly connected (no gateway).
    pub connected: bool,
    pub metric: u32,
}

/// Every route in `/proc/net/route` text, default route included.
pub fn parse_all(text: &str) -> Vec<Route> {
    let mut routes = Vec::new();
    for line in text.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let (Some(&iface), Some(&destination), Some(&gateway), Some(&mask)) = (fields.first(), fields.get(1), fields.get(2), fields.get(7)) else { continue };
        let metric = fields.get(6).and_then(|metric| metric.parse().ok()).unwrap_or(0);
        let (Ok(destination), Ok(gateway), Ok(mask)) = (u32::from_str_radix(destination, 16), u32::from_str_radix(gateway, 16), u32::from_str_radix(mask, 16)) else { continue };
        let mask = u32::from_be_bytes(mask.to_ne_bytes());
        if mask.leading_ones() != mask.count_ones() {
            continue;
        }
        if let Some(prefix) = Cidr::new(Ipv4Addr::from(destination.to_ne_bytes()), mask.count_ones() as u8) {
            routes.push(Route { interface: iface.to_owned(), prefix, connected: gateway == 0, metric });
        }
    }
    routes
}

/// This node's IPv4 addresses per interface.
pub fn interface_addresses() -> Vec<(String, Ipv4Addr)> {
    interface_prefixes().into_iter().map(|(name, address, _)| (name, address)).collect()
}

/// This node's IPv4 addresses per interface, with their prefix lengths.
pub fn interface_prefixes() -> Vec<(String, Ipv4Addr, u8)> {
    let mut out = Vec::new();
    let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs fills `list`, freed below; entries are read only while it lives.
    if unsafe { libc::getifaddrs(&mut list) } != 0 {
        return out;
    }
    let mut entry = list;
    while !entry.is_null() {
        // SAFETY: a node of the list getifaddrs returned.
        let ifa = unsafe { &*entry };
        if !ifa.ifa_addr.is_null() && i32::from(unsafe { (*ifa.ifa_addr).sa_family }) == libc::AF_INET {
            // SAFETY: AF_INET means address and netmask are sockaddr_in; the name is a C string.
            let address = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in) };
            let length = if ifa.ifa_netmask.is_null() { 32 } else { u32::from_be(unsafe { &*(ifa.ifa_netmask as *const libc::sockaddr_in) }.sin_addr.s_addr).count_ones() as u8 };
            let name = unsafe { std::ffi::CStr::from_ptr(ifa.ifa_name) }.to_string_lossy().into_owned();
            out.push((name, Ipv4Addr::from(u32::from_be(address.sin_addr.s_addr)), length));
        }
        entry = ifa.ifa_next;
    }
    // SAFETY: the list getifaddrs allocated, freed once.
    unsafe { libc::freeifaddrs(list) };
    out
}

/// The interface of the default route with the lowest metric, outside the tunnel `tun`.
/// With `wanted`, only that interface's default route counts.
pub fn upstream(routes: &[Route], tun: &str, wanted: Option<&str>) -> Option<String> {
    routes
        .iter()
        .filter(|route| route.prefix.prefix_len() == 0 && route.interface != tun && route.interface != "lo" && wanted.is_none_or(|wanted| route.interface == wanted))
        .min_by_key(|route| route.metric)
        .map(|route| route.interface.clone())
}

/// Directly connected networks outside the tunnel `tun`.
pub fn connected(routes: &[Route], tun: &str) -> Vec<Cidr> {
    let mut networks: Vec<Cidr> = routes.iter().filter(|route| route.connected && route.prefix.prefix_len() > 0 && route.interface != tun).map(|route| route.prefix).collect();
    networks.sort();
    networks.dedup();
    networks
}

pub fn all_routes() -> Vec<Route> {
    std::fs::read_to_string("/proc/net/route").map(|text| parse_all(&text)).unwrap_or_default()
}

/// The kernel's routes not on `skip`; empty without `/proc`.
pub fn routes(skip: &str) -> Vec<Cidr> {
    std::fs::read_to_string("/proc/net/route").map(|text| parse_routes(&text, skip)).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_proc_net_route() {
        // As a little-endian board prints it.
        let le = |octets: [u8; 4]| format!("{:08X}", u32::from_ne_bytes(octets));
        let text = format!(
            "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
             wlan0\t{}\t{}\t0003\t0\t0\t600\t{}\t0\t0\t0\n\
             wlan0\t{}\t00000000\t0001\t0\t0\t600\t{}\t0\t0\t0\n\
             br0\t{}\t00000000\t0001\t0\t0\t0\t{}\t0\t0\t0\n\
             kaonic0\t{}\t00000000\t0001\t0\t0\t0\t{}\t0\t0\t0\n",
            le([0, 0, 0, 0]), le([192, 168, 12, 1]), le([0, 0, 0, 0]),
            le([192, 168, 12, 0]), le([255, 255, 255, 0]),
            le([192, 168, 11, 0]), le([255, 255, 255, 0]),
            le([10, 77, 0, 0]), le([255, 255, 0, 0]),
        );
        let routes = parse_routes(&text, "kaonic0");
        assert_eq!(routes, vec!["192.168.12.0/24".parse().unwrap(), "192.168.11.0/24".parse::<Cidr>().unwrap()]);
        assert!(parse_routes("garbage\nwlan0 zz", "kaonic0").is_empty());
        let all = parse_all(&text);
        assert_eq!(all[0], Route { interface: "wlan0".into(), prefix: "0.0.0.0/0".parse().unwrap(), connected: false, metric: 600 });
        assert_eq!(all[2], Route { interface: "br0".into(), prefix: "192.168.11.0/24".parse().unwrap(), connected: true, metric: 0 });
        assert_eq!(connected(&all, "kaonic0"), vec!["192.168.11.0/24".parse().unwrap(), "192.168.12.0/24".parse::<Cidr>().unwrap()]);
    }

    #[test]
    fn the_upstream_is_the_cheapest_default_route_outside_the_tunnel() {
        let route = |interface: &str, prefix: &str, metric: u32| Route { interface: interface.into(), prefix: prefix.parse().unwrap(), connected: false, metric };
        let routes = [route("kaonic0", "0.0.0.0/0", 50), route("wlan0", "0.0.0.0/0", 600), route("usb0", "0.0.0.0/0", 200), route("usb0", "10.42.0.0/24", 0)];
        assert_eq!(upstream(&routes, "kaonic0", None).as_deref(), Some("usb0"));
        assert_eq!(upstream(&routes, "kaonic0", Some("wlan0")).as_deref(), Some("wlan0"));
        assert_eq!(upstream(&routes, "kaonic0", Some("eth0")), None);
        assert_eq!(upstream(&routes[..1], "kaonic0", None), None, "the mesh's own default route is no upstream");
    }
}
