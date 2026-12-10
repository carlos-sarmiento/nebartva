//! The reqwest transport's extra-root support for `ca_file`.
#![cfg(feature = "reqwest")]

use std::time::Duration;

use nebartva_resource::ReqwestTransport;
use serde_json::Value;

fn vector_certificate() -> String {
    let text = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../conformance/resource/config.json"),
    )
    .unwrap();
    let document: Value = serde_json::from_str(&text).unwrap();
    document["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["name"] == "ca-file")
        .unwrap()["input"]["files"]["/run/secrets/authority-ca.pem"]
        .as_str()
        .unwrap()
        .to_owned()
}

#[test]
fn root_certificates_load_from_a_pem_bundle() {
    let pem = vector_certificate();
    assert!(
        ReqwestTransport::with_root_certificates(Duration::from_secs(5), pem.as_bytes()).is_ok()
    );
    let bundle = format!("{pem}{pem}");
    assert!(
        ReqwestTransport::with_root_certificates(Duration::from_secs(5), bundle.as_bytes()).is_ok()
    );
}

#[test]
fn root_certificates_refuse_a_bundle_without_certificates() {
    assert!(ReqwestTransport::with_root_certificates(Duration::from_secs(5), b"").is_err());
    assert!(
        ReqwestTransport::with_root_certificates(Duration::from_secs(5), b"not a certificate\n")
            .is_err()
    );
}
