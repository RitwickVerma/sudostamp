//! Find the SudoStamp block in `/etc/pam.d/sudo` and read the phone's address(es) from the pam_rssh
//! lines, so the app asks the same phone sudo does (world-readable file, no privilege).

use std::net::{IpAddr, SocketAddr};

/// `install.sh` writes `# >>> SudoStamp >>> managed by ...`: match the start of the line.
const BEGIN: &str = "# >>> SudoStamp >>>";
const END: &str = "# <<< SudoStamp <<<";

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    /// No SudoStamp block: sudo does not ask the phone at all.
    NoBlock,
    /// A BEGIN without its END, or two blocks: the installer refuses these too.
    Damaged,
    /// The block has no pam_rssh line with a usable `ssh_agent_addr=`.
    NoAddress,
}

/// Where sudo asks for the phone: always its LAN address first, then, if the block has a second
/// pam_rssh line (`install.sh --tailnet-phone`), its tailnet address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Phone {
    pub lan: SocketAddr,
    pub tailnet: Option<SocketAddr>,
}

/// Inside the ranges Tailscale gives out: the installer writes no other second address.
pub fn is_tailnet(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => a.octets()[0] == 100 && a.octets()[1] & 0xc0 == 64,
        IpAddr::V6(a) => a.segments()[..3] == [0xfd7a, 0x115c, 0xa1e0],
    }
}

/// The phone's LAN address alone.
pub fn phone_address(text: &str) -> Result<SocketAddr, Error> {
    phone(text).map(|p| p.lan)
}

pub fn phone(text: &str) -> Result<Phone, Error> {
    let mut inside = false;
    let mut blocks = 0;
    // One entry per pam_rssh line, so a damaged first line is never answered with the second's.
    let mut addrs = Vec::new();
    for line in text.lines() {
        if line.starts_with(BEGIN) {
            if inside {
                return Err(Error::Damaged);
            }
            inside = true;
            blocks += 1;
        } else if line.trim_end() == END {
            if !inside {
                return Err(Error::Damaged);
            }
            inside = false;
        } else if inside {
            let rule = line.trim_start();
            if !rule.starts_with('#') && rule.contains("pam_rssh") {
                addrs.push(
                    rule.split_whitespace()
                        .find_map(|t| t.strip_prefix("ssh_agent_addr="))
                        .and_then(|a| a.parse::<SocketAddr>().ok())
                        .filter(|a| a.port() != 0),
                );
            }
        }
    }
    match (blocks, inside) {
        (0, _) => Err(Error::NoBlock),
        (1, false) => Ok(Phone {
            lan: addrs.first().copied().flatten().ok_or(Error::NoAddress)?,
            tailnet: addrs
                .get(1)
                .copied()
                .flatten()
                .filter(|a| is_tailnet(a.ip())),
        }),
        _ => Err(Error::Damaged),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BLOCK: &str = "\
# >>> SudoStamp >>> managed by tools/install.sh; 'install.sh rollback' removes it
auth       [success=ignore default=1]  pam_exec.so quiet /usr/local/sbin/sudostamp-probe phone=192.168.1.20:7777 keys=/etc/authorized_keys
auth       sufficient   pam_rssh.so ssh_agent_addr=192.168.1.20:7777 auth_key_file=/etc/authorized_keys/${user}.keys cue cue_prompt=SudoStamp-approve-on-your-phone-(up-to-60s)
# <<< SudoStamp <<<
";

    fn file(block: &str) -> String {
        format!(
            "#%PAM-1.0\nauth sufficient pam_other.so ssh_agent_addr=9.9.9.9:1\n{block}auth include system-auth\n"
        )
    }

    #[test]
    fn ipv4() {
        assert_eq!(
            phone_address(&file(BLOCK)),
            Ok("192.168.1.20:7777".parse().unwrap())
        );
    }

    #[test]
    fn ipv6() {
        let b = BLOCK.replace("192.168.1.20:7777 auth_key", "[fd00::1234]:7777 auth_key");
        assert_eq!(
            phone_address(&file(&b)),
            Ok("[fd00::1234]:7777".parse().unwrap())
        );
    }

    #[test]
    fn only_the_blocks_own_pam_rssh_line_counts() {
        // The decoy outside the block names another address; the probe line names the phone too
        // but is not the module line.
        let b = BLOCK.replace("192.168.1.20:7777 auth_key", "10.0.0.2:7777 auth_key");
        assert_eq!(
            phone_address(&file(&b)),
            Ok("10.0.0.2:7777".parse().unwrap())
        );
    }

    /// What `install.sh apply --phone ... --tailnet-phone ...` writes.
    const TWO: &str = "\
# >>> SudoStamp >>> managed by tools/install.sh; 'install.sh rollback' removes it
auth       [success=ignore ignore=ignore default=1]  pam_exec.so quiet /usr/local/sbin/sudostamp-probe first phone=192.0.2.20:7777 keys=/etc/authorized_keys budget=1.5
auth       [success=done new_authtok_reqd=done default=2]   pam_rssh.so ssh_agent_addr=192.0.2.20:7777 auth_key_file=/etc/authorized_keys/${user}.keys cue
auth       [success=ignore ignore=ignore default=1]  pam_exec.so quiet /usr/local/sbin/sudostamp-probe phone=100.64.0.10:7777 keys=/etc/authorized_keys budget=2.5
auth       sufficient   pam_rssh.so ssh_agent_addr=100.64.0.10:7777 auth_key_file=/etc/authorized_keys/${user}.keys cue
auth       [success=ignore ignore=ignore default=ignore]  pam_exec.so quiet /usr/local/sbin/sudostamp-probe after phone=192.0.2.20:7777 keys=/etc/authorized_keys
# <<< SudoStamp <<<
";

    #[test]
    fn a_second_line_is_the_tailnet_address_and_the_first_stays_the_phones() {
        let lan = "192.0.2.20:7777".parse().unwrap();
        assert_eq!(phone_address(&file(TWO)), Ok(lan));
        assert_eq!(
            phone(&file(TWO)),
            Ok(Phone {
                lan,
                tailnet: Some("100.64.0.10:7777".parse().unwrap())
            })
        );
        let v6 = TWO.replace("addr=100.64.0.10:7777", "addr=[fd7a:115c:a1e0::10]:7777");
        assert_eq!(
            phone(&file(&v6)).unwrap().tailnet,
            Some("[fd7a:115c:a1e0::10]:7777".parse().unwrap())
        );
        assert_eq!(phone(&file(BLOCK)).unwrap().tailnet, None);
    }

    #[test]
    fn a_bad_second_address_is_none_and_a_bad_first_is_not_replaced_by_the_second() {
        for bad in [
            "100.64.0.10",
            "100.64.0.10:0",
            "phone:7777",
            "192.0.2.9:7777",
        ] {
            let b = TWO.replace("addr=100.64.0.10:7777", &format!("addr={bad}"));
            let p = phone(&file(&b)).unwrap();
            assert_eq!(p.tailnet, None, "{bad}");
            assert_eq!(p.lan, "192.0.2.20:7777".parse().unwrap());
        }
        let b = TWO.replace("addr=192.0.2.20:7777", "addr=phone:7777");
        assert_eq!(phone(&file(&b)), Err(Error::NoAddress));
        assert_eq!(
            phone(&TWO.replace("# <<< SudoStamp <<<\n", "")),
            Err(Error::Damaged)
        );
    }

    #[test]
    fn the_tailnet_ranges_end_where_tailscales_do() {
        for (ip, want) in [
            ("100.64.0.0", true),
            ("100.127.255.255", true),
            ("100.63.255.255", false),
            ("100.128.0.0", false),
            ("10.64.0.1", false),
            ("fd7a:115c:a1e0::10", true),
            ("fd7a:115c:a1e0:ffff::1", true),
            ("fd7a:115c:a1e1::1", false),
            ("fd00::1", false),
        ] {
            assert_eq!(is_tailnet(ip.parse().unwrap()), want, "{ip}");
        }
    }

    #[test]
    fn no_block_damaged_and_no_address() {
        assert_eq!(phone_address(""), Err(Error::NoBlock));
        assert_eq!(
            phone_address("auth sufficient pam_rssh.so ssh_agent_addr=1.2.3.4:7777\n"),
            Err(Error::NoBlock)
        );
        let begin_only = BLOCK.replace("# <<< SudoStamp <<<\n", "");
        assert_eq!(phone_address(&begin_only), Err(Error::Damaged));
        assert_eq!(
            phone_address(&format!("{BLOCK}{BLOCK}")),
            Err(Error::Damaged)
        );
        assert_eq!(phone_address("# <<< SudoStamp <<<\n"), Err(Error::Damaged));
        let nested = format!("{BEGIN}\n{BLOCK}");
        assert_eq!(phone_address(&nested), Err(Error::Damaged));
        let none = BLOCK.replace("ssh_agent_addr=192.168.1.20:7777", "");
        assert_eq!(phone_address(&none), Err(Error::NoAddress));
    }

    #[test]
    fn bad_addresses_and_comments_are_not_addresses() {
        for bad in [
            "ssh_agent_addr=phone.local:7777",
            "ssh_agent_addr=1.2.3.4",
            "ssh_agent_addr=1.2.3.4:0",
            "ssh_agent_addr=1.2.3.4:99999",
            "ssh_agent_addr=[fe80::1%wlan0]:7777",
        ] {
            let b = BLOCK.replace("ssh_agent_addr=192.168.1.20:7777", bad);
            assert_eq!(phone_address(&file(&b)), Err(Error::NoAddress), "{bad}");
        }
        let commented = BLOCK.replace(
            "auth       sufficient   pam_rssh",
            "#auth       sufficient   pam_rssh",
        );
        assert_eq!(phone_address(&commented), Err(Error::NoAddress));
    }
}
