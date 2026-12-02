//! Canonical private inputs for the ACL-enabled Apply request domain.
use etd_contract::NetworkSpec;
use etd_sysfx::InstallKey;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

pub(super) fn protect_digest_fields(spec: &mut NetworkSpec, key: &InstallKey) {
    // Endpoint authorities may also carry userinfo. MAC every endpoint
    // in v4 so even malformed inputs have an unambiguous representation.
    for (field, endpoints) in [
        ("peers", &mut spec.peers),
        ("listeners", &mut spec.listeners),
        ("mapped_listeners", &mut spec.mapped_listeners),
    ] {
        for uri in endpoints {
            mac_v4_value(uri, key, field, "");
        }
    }
    let Some(policy) = &mut spec.acl else {
        return;
    };
    for declaration in &mut policy.declares {
        if let Some(secret) = &mut declaration.secret {
            mac_v4_value(secret, key, "acl.declares.secret", &declaration.name);
        }
    }
}

// Bind private v4 values to the field and, for a declaration, the group name.
fn mac_v4_value(secret: &mut String, key: &InstallKey, field: &str, name: &str) {
    let mut mac = Hmac::<Sha256>::new_from_slice(&key.0).expect("HMAC accepts any key length");
    mac.update(b"etd.v1/secret/v4\0");
    for part in [field.as_bytes(), name.as_bytes(), secret.as_bytes()] {
        mac.update(&(part.len() as u64).to_be_bytes());
        mac.update(part);
    }
    *secret = super::finish_secret_mac(mac);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service::{DigestMessage, request_digest};
    use etd_contract::{
        capability,
        v1::{AclDeclaration, AclPolicy, ApplyRequest},
    };
    use prost::Message;

    #[test]
    fn acl_digest_binds_declared_group_and_uses_only_a_keyed_representation() {
        let marker = uuid::Uuid::new_v4().to_string();
        let key = InstallKey([7; 32]);
        let mut body = ApplyRequest {
            spec: Some(NetworkSpec {
                peers: vec![format!("https://{marker}@example.invalid")],
                acl: Some(AclPolicy {
                    declares: ["one", "two"]
                        .map(|name| AclDeclaration {
                            name: name.into(),
                            secret: Some(marker.clone()),
                            secret_set: false,
                        })
                        .to_vec(),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            understood_config_capabilities: vec![capability::CONFIG_ACL.into()],
            ..Default::default()
        };
        assert_eq!(body.digest_domain(), b"etd.v1/request/v4\0");
        let mut clear = body.clone();
        clear.spec.as_mut().unwrap().acl = None;
        assert_eq!(clear.digest_domain(), body.digest_domain());
        assert!(clear.prior_domain().is_some());
        assert!(body.prior_domain().is_none());
        assert!(
            !clear
                .digest_bytes(&key, clear.digest_domain())
                .windows(marker.len())
                .any(|s| s == marker.as_bytes())
        );
        let bytes = body.digest_bytes(&key, body.digest_domain());
        assert!(!bytes.windows(marker.len()).any(|s| s == marker.as_bytes()));
        let groups = ApplyRequest::decode(bytes.as_slice())
            .unwrap()
            .spec
            .unwrap()
            .acl
            .unwrap()
            .declares;
        assert!(groups[0].secret != groups[1].secret);
        let initial = request_digest("Apply", "20", 1, &body, &key);
        assert_ne!(
            initial,
            request_digest("Apply", "20", 1, &body, &InstallKey([8; 32]))
        );
        body.spec.as_mut().unwrap().acl.as_mut().unwrap().declares[0].secret_set = true;
        assert_eq!(initial, request_digest("Apply", "20", 1, &body, &key));
        body.spec.as_mut().unwrap().acl.as_mut().unwrap().declares[0].secret = None;
        assert_ne!(initial, request_digest("Apply", "20", 1, &body, &key));
    }
}
