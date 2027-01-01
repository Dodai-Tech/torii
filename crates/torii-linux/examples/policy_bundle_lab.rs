//! Fixed first-install bundle for the disposable hosted namespace fixture.
use torii_linux::input_policy::{InputPolicy, ManagementAccess};
use torii_linux::policy_bundle::{Forwarding, Ipv6, Options, plan};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = torii_linux::parse_config(include_str!("../assets/gateway.toml"))?;
    let management = [ManagementAccess {
        source: "192.168.10.2/32",
        port: 8443,
    }];
    let options = Options {
        forwarding: Forwarding::Standalone,
        ipv6: Ipv6::Block,
        input: InputPolicy {
            management: &management,
            lan_dhcp_server: false,
            wan_dhcp_client: true,
        },
    };
    print!("{}", plan(&config, &options)?.batch());
    Ok(())
}
