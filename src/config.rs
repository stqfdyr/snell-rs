//! 读官方格式的 `snell.conf`。不支持的选项一律报错，不悄悄忽略。

use std::net::{IpAddr, SocketAddr};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Families {
    PreferIpv4,
    PreferIpv6,
    OnlyIpv4,
    OnlyIpv6,
}

/// 没有实现 `Debug`：里面有密钥
pub struct Config {
    pub listen: Vec<SocketAddr>,
    pub psk: Vec<u8>,
    /// 空表示用系统的 `/etc/resolv.conf`
    pub dns: Vec<IpAddr>,
    pub families: Families,
    /// 允许访问内网和本机
    pub allow_private: bool,
}

impl Config {
    pub fn parse(text: &str) -> Result<Self, String> {
        let (mut listen, mut psk, mut dns) = (Vec::new(), None, Vec::new());
        let (mut families, mut ipv6, mut allow_private) = (None, true, false);
        let mut in_section = false;
        for (number, line) in text.lines().enumerate() {
            // 与官方一致：前面有空格的分号起是注释
            let line = line.split(" ;").next().unwrap_or_default().trim();
            if line.is_empty() || line.starts_with(['#', ';']) {
                continue;
            }
            let fail = |why: &str| Err(format!("line {}: {why}", number + 1));
            if line.starts_with('[') {
                if line != "[snell-server]" {
                    return fail("only the [snell-server] section is recognised");
                }
                in_section = true;
                continue;
            }
            let Some((key, value)) = line.split_once('=').filter(|_| in_section) else {
                return fail("expected `name = value` under [snell-server]");
            };
            let (key, value) = (key.trim(), value.trim());
            match key {
                "listen" => match list(value) {
                    Some(all) => listen = all,
                    None => return fail("listen must be address:port, separated by commas"),
                },
                "psk" => psk = Some(value.as_bytes().to_vec()),
                "mode" if value == "default" => {}
                "mode" => return fail("only mode = default is supported"),
                "dns" => match list(value) {
                    Some(all) => dns = all,
                    None => return fail("dns must be IP addresses, separated by commas"),
                },
                "dns-ip-preference" | "ipv-preference" => {
                    families = Some(match value {
                        "prefer-ipv4" => Families::PreferIpv4,
                        // 官方的 default 实测是先试 IPv6
                        "default" | "prefer-ipv6" => Families::PreferIpv6,
                        "ipv4-only" => Families::OnlyIpv4,
                        "ipv6-only" => Families::OnlyIpv6,
                        _ => return fail("unknown value"),
                    });
                }
                "ipv6" => match value.parse() {
                    Ok(value) => ipv6 = value,
                    Err(_) => return fail("ipv6 must be true or false"),
                },
                "allow-private" => match value.parse() {
                    Ok(value) => allow_private = value,
                    Err(_) => return fail("allow-private must be true or false"),
                },
                _ => return fail(&format!("unsupported option {key}")),
            }
        }
        if listen.is_empty() {
            return Err("missing listen".into());
        }
        let psk = psk.ok_or("missing psk")?;
        if !(12..=255).contains(&psk.len()) {
            return Err("psk must be 12 to 255 bytes long".into());
        }
        let fallback = if ipv6 {
            Families::PreferIpv6
        } else {
            Families::OnlyIpv4
        };
        Ok(Self {
            listen,
            psk,
            dns,
            families: families.unwrap_or(fallback),
            allow_private,
        })
    }
}

fn list<T: std::str::FromStr>(value: &str) -> Option<Vec<T>> {
    value
        .split(',')
        .map(|item| item.trim().parse().ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(options: &str) -> Result<Config, String> {
        Config::parse(&format!(
            "[snell-server]\nlisten = 0.0.0.0:1\npsk = 0123456789ab\n{options}"
        ))
    }

    #[test]
    fn reads_every_option() {
        let config = Config::parse(
            "# comment\n[snell-server]\nlisten=0.0.0.0:7000, [::]:7000\npsk = a=b 0123456789\n\
             mode = default\ndns = 1.1.1.1, 2606:4700::1111\n\
             dns-ip-preference = prefer-ipv4\nallow-private = true\n",
        )
        .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(config.listen.len(), 2);
        assert_eq!(config.psk, b"a=b 0123456789");
        assert_eq!(config.dns.len(), 2);
        assert_eq!(config.families, Families::PreferIpv4);
        assert!(config.allow_private);
    }

    /// 官方只认前面有空格的分号，井号和紧挨着的分号都算内容
    #[test]
    fn strips_comments_like_the_official_server() {
        for (line, want) in [
            ("psk = 0123456789ab ; note", &b"0123456789ab"[..]),
            ("psk = 0123456789ab;note", b"0123456789ab;note"),
            ("psk = 0123456789ab # note", b"0123456789ab # note"),
        ] {
            let config = parse(line).unwrap_or_else(|e| panic!("{e}"));
            assert_eq!(config.psk, want);
        }
    }

    #[test]
    fn defaults_are_safe_and_match_the_official_server() {
        let config = parse("").unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(config.families, Families::PreferIpv6);
        assert!(!config.allow_private);
        let config = parse("ipv6 = false").unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(config.families, Families::OnlyIpv4);
    }

    #[test]
    fn rejects_what_it_cannot_honour() {
        for options in [
            "mode = unshaped",
            "obfs = http",
            "egress-interface = eth0",
            "ipv6 = maybe",
            "dns = resolver.example",
            "psk = short",
            "listen = 7000",
            "[other]",
            "nonsense",
        ] {
            assert!(parse(options).is_err(), "{options}");
        }
        assert!(Config::parse("listen = 0.0.0.0:1").is_err());
        assert!(Config::parse("[snell-server]\npsk = 0123456789ab").is_err());
    }
}
