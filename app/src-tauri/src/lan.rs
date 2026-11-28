//! Read-only local LAN IPv4 address discovery for Allow LAN sharing display.
use crate::error::Result;
use std::collections::BTreeSet;
use std::net::Ipv4Addr;

pub fn is_kat_tun_adapter(friendly_name: &str, description: &str) -> bool {
    let friendly = friendly_name.trim();
    let desc = description.trim();
    friendly
        .get(..4)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("kat-"))
        || desc.to_ascii_lowercase().contains("wintun")
}

pub fn is_usable_lan_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    !ip.is_unspecified()
        && !ip.is_multicast()
        && !ip.is_broadcast()
        && a != 127
        && !(a == 169 && b == 254)
        && !(a == 198 && (b == 18 || b == 19))
}

pub fn filter_lan_ipv4(ips: impl IntoIterator<Item = Ipv4Addr>) -> Vec<String> {
    let set: BTreeSet<Ipv4Addr> = ips.into_iter().filter(|&ip| is_usable_lan_ipv4(ip)).collect();
    set.into_iter().map(|ip| ip.to_string()).collect()
}

#[cfg(windows)]
pub fn addresses() -> Result<Vec<String>> {
    use crate::error::Error;
    use crate::windows::identity::string;
    use windows_sys::Win32::{
        Foundation::ERROR_BUFFER_OVERFLOW,
        NetworkManagement::{IpHelper::*, Ndis::*},
        Networking::WinSock::{AF_INET, SOCKADDR_IN},
    };

    unsafe {
        let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
        let mut bytes = 32768u32;
        let mut buffer = vec![0u64; (bytes as usize + 7) / 8];
        let mut rc = GetAdaptersAddresses(
            AF_INET as u32,
            flags,
            std::ptr::null(),
            buffer.as_mut_ptr().cast(),
            &mut bytes,
        );
        if rc == ERROR_BUFFER_OVERFLOW {
            if bytes > 4 * 1024 * 1024 {
                return Err(Error::new("ADAPTER_QUERY", "网络适配器列表过大"));
            }
            buffer = vec![0u64; (bytes as usize + 7) / 8];
            rc = GetAdaptersAddresses(
                AF_INET as u32,
                flags,
                std::ptr::null(),
                buffer.as_mut_ptr().cast(),
                &mut bytes,
            );
        }
        if rc != 0 {
            return Err(Error::new("ADAPTER_QUERY", "无法查询本地局域网地址"));
        }

        let mut ips = Vec::new();
        let mut cur = buffer.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        let mut adapter_count = 0usize;
        while !cur.is_null() {
            adapter_count += 1;
            if adapter_count > 1024 {
                break;
            }
            let adapter = &*cur;
            let friendly = string(adapter.FriendlyName);
            let desc = string(adapter.Description);
            if adapter.OperStatus == IfOperStatusUp
                && adapter.IfType != IF_TYPE_SOFTWARE_LOOPBACK
                && adapter.IfType != IF_TYPE_TUNNEL
                && adapter.TunnelType == TUNNEL_TYPE_NONE
                && !is_kat_tun_adapter(&friendly, &desc)
            {
                let mut u = adapter.FirstUnicastAddress;
                let mut addr_count = 0usize;
                while !u.is_null() {
                    addr_count += 1;
                    if addr_count > 256 {
                        break;
                    }
                    let unicast = &*u;
                    if !unicast.Address.lpSockaddr.is_null()
                        && unicast.Address.iSockaddrLength
                            >= std::mem::size_of::<SOCKADDR_IN>() as i32
                    {
                        let sa = &*unicast.Address.lpSockaddr.cast::<SOCKADDR_IN>();
                        if sa.sin_family == AF_INET {
                            let ip = Ipv4Addr::from(sa.sin_addr.S_un.S_addr.to_ne_bytes());
                            ips.push(ip);
                        }
                    }
                    u = unicast.Next;
                }
            }
            cur = adapter.Next;
        }
        Ok(filter_lan_ipv4(ips))
    }
}

#[cfg(not(windows))]
pub fn addresses() -> Result<Vec<String>> {
    Ok(Vec::new())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filters_loopback_link_local_benchmark_special_and_deduplicates_sorted() {
        let input = vec![
            Ipv4Addr::new(192, 168, 1, 20),
            Ipv4Addr::new(127, 0, 0, 1),
            Ipv4Addr::new(127, 1, 2, 3),
            Ipv4Addr::new(169, 254, 10, 5),
            Ipv4Addr::new(198, 18, 0, 1),
            Ipv4Addr::new(198, 19, 255, 254),
            Ipv4Addr::new(0, 0, 0, 0),
            Ipv4Addr::new(224, 0, 0, 251),
            Ipv4Addr::new(255, 255, 255, 255),
            Ipv4Addr::new(10, 0, 0, 8),
            Ipv4Addr::new(192, 168, 1, 2),
            Ipv4Addr::new(192, 168, 1, 20),
            Ipv4Addr::new(172, 16, 4, 9),
        ];
        assert_eq!(
            filter_lan_ipv4(input),
            vec![
                "10.0.0.8".to_string(),
                "172.16.4.9".to_string(),
                "192.168.1.2".to_string(),
                "192.168.1.20".to_string(),
            ]
        );
    }

    #[test]
    fn identifies_kat_and_wintun_adapters() {
        assert!(is_kat_tun_adapter("Kat-a1b2c3d4e5f6", "Wintun Userspace Tunnel"));
        assert!(is_kat_tun_adapter("kat-test", "Virtual Adapter"));
        assert!(is_kat_tun_adapter("Ethernet 2", "Wintun Userspace Tunnel"));
        assert!(!is_kat_tun_adapter("WLAN", "Intel(R) Wi-Fi 6 AX201"));
        assert!(!is_kat_tun_adapter("以太网", "Realtek PCIe GbE Family Controller"));
    }

    #[cfg(not(windows))]
    #[test]
    fn non_windows_returns_empty() {
        assert_eq!(addresses().unwrap(), Vec::<String>::new());
    }
}
