//! Cross-check the Prost wire contract against the independently implemented protoc.

use std::io::Write;
use std::process::{Command, Stdio};

use prost::Message;
use torii::status::v1::GatewayStatus;

fn protoc(mode: &str, input: &[u8]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut child = Command::new(protoc_bin_vendored::protoc_bin_path()?)
        .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../torii-protocol"))
        .args([mode, "-Iproto", "proto/torii/gateway/v1/status.proto"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    child
        .stdin
        .take()
        .ok_or("missing protoc stdin")?
        .write_all(input)?;
    let output = child.wait_with_output()?;
    if !output.status.success() {
        return Err("protoc failed".into());
    }
    Ok(output.stdout)
}

#[test]
fn protoc_and_prost_exchange_binary_messages() -> Result<(), Box<dyn std::error::Error>> {
    let text = b"gateway_id: \"a\"\nobserved_at_unix_ms: 0\ninventory_availability: INVENTORY_AVAILABILITY_AVAILABLE\ninterfaces { name: \"e\" index: 2 state: INTERFACE_STATE_UP }\n";
    let bytes = protoc("--encode=torii.gateway.v1.GatewayStatus", text)?;
    let message = GatewayStatus::decode(bytes.as_slice())?;
    assert_eq!(message.gateway_id, "a");
    assert_eq!(message.observed_at_unix_ms, Some(0));
    assert_eq!(message.interfaces[0].name, b"e");
    let reencoded = message.encode_to_vec();
    assert_eq!(reencoded, bytes);
    let decoded_text = protoc("--decode=torii.gateway.v1.GatewayStatus", &reencoded)?;
    let decoded_text = String::from_utf8(decoded_text)?;
    assert!(decoded_text.contains("gateway_id: \"a\""));
    assert!(decoded_text.contains("observed_at_unix_ms: 0"));
    assert!(decoded_text.contains("INTERFACE_STATE_UP"));
    Ok(())
}
