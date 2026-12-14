use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use anyhow::Result;

#[derive(Debug, Default)]
pub struct InterfaceSummary {
    pub name: String,
    pub mac: Option<String>,
    pub addrs: Vec<String>,
    pub is_up: bool,
    pub is_loopback: bool,
}

pub fn iface_cmd() -> Result<()> {
    let ifaces = list_interfaces()?;
    println!("Available network interfaces:");
    for iface in ifaces {
        let mac = iface.mac.as_deref().unwrap_or("");
        println!("  {}: {}", iface.name, mac);
        for addr in iface.addrs {
            println!("    {addr}");
        }
    }
    println!();
    Ok(())
}

#[cfg(unix)]
pub fn list_interfaces() -> Result<Vec<InterfaceSummary>> {
    use std::ffi::CStr;
    use std::ptr;

    let mut head: *mut libc::ifaddrs = ptr::null_mut();
    // SAFETY: standard POSIX getifaddrs call writing into our local pointer.
    let rc = unsafe { libc::getifaddrs(&mut head) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error().into());
    }

    let mut map: BTreeMap<String, InterfaceSummary> = BTreeMap::new();
    let mut cur = head;

    while !cur.is_null() {
        // SAFETY: `cur` is a valid node in the list returned by getifaddrs.
        let ifa = unsafe { &*cur };
        if !ifa.ifa_name.is_null() {
            // SAFETY: ifa_name is a valid NUL-terminated C string.
            let name = unsafe { CStr::from_ptr(ifa.ifa_name) }
                .to_string_lossy()
                .into_owned();
            let entry = map.entry(name.clone()).or_insert_with(|| InterfaceSummary {
                name: name.clone(),
                mac: None,
                addrs: Vec::new(),
                is_up: (ifa.ifa_flags & (libc::IFF_UP as u32)) != 0,
                is_loopback: (ifa.ifa_flags & (libc::IFF_LOOPBACK as u32)) != 0,
            });

            if !ifa.ifa_addr.is_null() {
                // SAFETY: ifa_addr points to a valid sockaddr.
                let family = unsafe { (*ifa.ifa_addr).sa_family } as i32;
                match family {
                    libc::AF_INET => {
                        // SAFETY: sa_family == AF_INET guarantees sockaddr_in layout; read_unaligned avoids alignment UB.
                        let sin = unsafe {
                            ptr::read_unaligned(ifa.ifa_addr.cast::<libc::sockaddr_in>())
                        };
                        let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                        let prefix = if !ifa.ifa_netmask.is_null()
                            && unsafe { (*ifa.ifa_netmask).sa_family } as i32 == libc::AF_INET
                        {
                            let mask = unsafe {
                                ptr::read_unaligned(ifa.ifa_netmask.cast::<libc::sockaddr_in>())
                            };
                            u32::from_be(mask.sin_addr.s_addr).count_ones()
                        } else {
                            32
                        };
                        entry.addrs.push(format!("{}/{prefix}", IpAddr::V4(ip)));
                    }
                    libc::AF_INET6 => {
                        // SAFETY: sa_family == AF_INET6 guarantees sockaddr_in6 layout; read_unaligned avoids alignment UB.
                        let sin6 = unsafe {
                            ptr::read_unaligned(ifa.ifa_addr.cast::<libc::sockaddr_in6>())
                        };
                        let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
                        let prefix = if !ifa.ifa_netmask.is_null()
                            && unsafe { (*ifa.ifa_netmask).sa_family } as i32 == libc::AF_INET6
                        {
                            let mask = unsafe {
                                ptr::read_unaligned(ifa.ifa_netmask.cast::<libc::sockaddr_in6>())
                            };
                            mask.sin6_addr
                                .s6_addr
                                .iter()
                                .map(|b| b.count_ones())
                                .sum::<u32>()
                        } else {
                            128
                        };
                        entry.addrs.push(format!("{}/{prefix}", IpAddr::V6(ip)));
                    }
                    #[cfg(target_os = "linux")]
                    libc::AF_PACKET => {
                        // SAFETY: sa_family == AF_PACKET guarantees sockaddr_ll layout.
                        let sll = unsafe { &*(ifa.ifa_addr.cast::<libc::sockaddr_ll>()) };
                        if sll.sll_halen == 6 {
                            let m = &sll.sll_addr[0..6];
                            if m.iter().any(|&b| b != 0) {
                                entry.mac = Some(format!(
                                    "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                                    m[0], m[1], m[2], m[3], m[4], m[5]
                                ));
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        cur = ifa.ifa_next;
    }

    // SAFETY: free the list allocated by getifaddrs.
    unsafe { libc::freeifaddrs(head) };

    Ok(map.into_values().collect())
}

#[cfg(not(unix))]
pub fn list_interfaces() -> Result<Vec<InterfaceSummary>> {
    Ok(Vec::new())
}
