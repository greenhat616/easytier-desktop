//! Write-only configuration choices. Never part of a saved profile or spec.
use crate::{ConfigRejection, Secret, SecretInput};
use etd_contract::{NetworkSpec, capability, v1::secure_mode::KeySource};
use std::{collections::BTreeMap, fmt};

/// Deleting an ACL declaration is the clear operation. Empty values cannot
/// represent a credential, and no implicit Keep is allowed on a new group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AclSecretInput {
    Keep,
    Set(Secret),
}

#[derive(Clone, Default, PartialEq, Eq)]
pub struct ExtendedSecretInputs {
    pub private_key: Option<SecretInput>,
    pub public_key: Option<SecretInput>,
    pub credential: Option<SecretInput>,
    pub managed: BTreeMap<String, SecretInput>,
    pub acl: BTreeMap<String, AclSecretInput>,
}

impl fmt::Debug for ExtendedSecretInputs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExtendedSecretInputs")
            .finish_non_exhaustive()
    }
}

impl ExtendedSecretInputs {
    /// No choice may address an absent/different source, duplicate credential
    /// identity, or a capability the caller does not explicitly understand.
    pub(super) fn valid_for(
        &self,
        spec: &NetworkSpec,
        understood: &[String],
        current: Option<&NetworkSpec>,
        network_secret: &SecretInput,
    ) -> bool {
        let understands = |cap: &str| understood.iter().any(|value| value == cap);
        let source = spec
            .secure_mode
            .as_ref()
            .and_then(|mode| mode.key_source.as_ref());
        let same = same_identity_source(spec, current, network_secret);
        if !self.valid_acl_for(spec, understood, current, network_secret) {
            return false;
        }
        let valid = |choice: &SecretInput, keep: bool| match choice {
            SecretInput::Keep => keep,
            SecretInput::Set(secret) => !secret.expose().is_empty(),
            SecretInput::Clear => true,
        };
        let keys_match = match source {
            Some(KeySource::OwnKeys(_)) => {
                understands(capability::CONFIG_SECURE_MODE)
                    && self.credential.is_none()
                    && self
                        .private_key
                        .as_ref()
                        .is_some_and(|choice| valid(choice, same))
                    && self.public_key.as_ref().is_some_and(|choice| {
                        valid(choice, same && self.private_key == Some(SecretInput::Keep))
                    })
            }
            Some(KeySource::Credential(_)) => {
                understands(capability::CONFIG_SECURE_MODE)
                    && understands(capability::CONFIG_CREDENTIAL)
                    && self.private_key.is_none()
                    && self.public_key.is_none()
                    && self
                        .credential
                        .as_ref()
                        .is_some_and(|choice| valid(choice, same))
            }
            None => {
                self.private_key.is_none() && self.public_key.is_none() && self.credential.is_none()
            }
        };
        if !keys_match {
            return false;
        }
        let Some(list) = &spec.managed_credentials else {
            return self.managed.is_empty();
        };
        if !understands(capability::CONFIG_MANAGED_CREDENTIALS)
            || list.values.len() != self.managed.len()
        {
            return false;
        }
        self.managed.iter().all(|(id, choice)| {
            list.values
                .iter()
                .filter(|entry| &entry.credential_id == id)
                .count()
                == 1
                && valid(
                    choice,
                    same && current
                        .and_then(|old| old.managed_credentials.as_ref())
                        .is_some_and(|old| {
                            old.values
                                .iter()
                                .filter(|entry| &entry.credential_id == id)
                                .count()
                                == 1
                        }),
                )
        })
    }

    pub(super) fn valid_acl_for(
        &self,
        spec: &NetworkSpec,
        understood: &[String],
        current: Option<&NetworkSpec>,
        network_secret: &SecretInput,
    ) -> bool {
        self.acl_rejection(spec, understood, current, network_secret)
            .is_none()
    }

    pub(super) fn acl_rejection(
        &self,
        spec: &NetworkSpec,
        understood: &[String],
        current: Option<&NetworkSpec>,
        network_secret: &SecretInput,
    ) -> Option<ConfigRejection> {
        let Some(policy) = &spec.acl else {
            return (!self.acl.is_empty()).then_some(ConfigRejection::AclDeclarationsInvalid);
        };
        if !understood.iter().any(|cap| cap == capability::CONFIG_ACL) {
            return Some(ConfigRejection::UnsupportedRow(
                capability::CONFIG_ACL.into(),
            ));
        }
        let same = same_identity_source(spec, current, network_secret);
        for (index, group) in policy.declares.iter().enumerate() {
            let name = &group.name;
            if name.is_empty()
                || policy
                    .declares
                    .iter()
                    .filter(|other| &other.name == name)
                    .count()
                    != 1
            {
                return Some(ConfigRejection::AclDeclarationsInvalid);
            }
            let valid = match self.acl.get(name) {
                Some(AclSecretInput::Set(secret)) => !secret.expose().is_empty(),
                Some(AclSecretInput::Keep) => {
                    same && current.and_then(|old| old.acl.as_ref()).is_some_and(|old| {
                        old.declares
                            .iter()
                            .filter(|other| &other.name == name)
                            .count()
                            == 1
                    })
                }
                None => false,
            };
            if !valid {
                return Some(ConfigRejection::AclSecretRequired { group: index + 1 });
            }
        }
        (policy.declares.len() != self.acl.len()).then_some(ConfigRejection::AclDeclarationsInvalid)
    }

    /// Called only while constructing the outgoing Apply.
    pub(super) fn write_into(&self, spec: &mut NetworkSpec) {
        fn wire(choice: &SecretInput) -> Option<String> {
            match choice {
                SecretInput::Keep => None,
                SecretInput::Clear => Some(String::new()),
                SecretInput::Set(secret) => Some(secret.expose().to_owned()),
            }
        }
        match spec
            .secure_mode
            .as_mut()
            .and_then(|mode| mode.key_source.as_mut())
        {
            Some(KeySource::OwnKeys(keys)) => {
                keys.private_key = self.private_key.as_ref().and_then(wire);
                keys.public_key = self.public_key.as_ref().and_then(wire);
            }
            Some(KeySource::Credential(credential)) => {
                credential.secret = self.credential.as_ref().and_then(wire);
            }
            None => {}
        }
        if let Some(list) = &mut spec.managed_credentials {
            for entry in &mut list.values {
                entry.credential_secret = self.managed.get(&entry.credential_id).and_then(wire);
            }
        }
        if let Some(policy) = &mut spec.acl {
            for group in &mut policy.declares {
                group.secret = match self.acl.get(&group.name) {
                    Some(AclSecretInput::Set(secret)) => Some(secret.expose().to_owned()),
                    _ => None,
                };
            }
        }
    }
}

/// Retention authority follows the current instance/network and secure-mode source.
fn same_identity_source(
    spec: &NetworkSpec,
    current: Option<&NetworkSpec>,
    network_secret: &SecretInput,
) -> bool {
    let source = spec
        .secure_mode
        .as_ref()
        .and_then(|mode| mode.key_source.as_ref());
    let old_source = current
        .and_then(|spec| spec.secure_mode.as_ref())
        .and_then(|mode| mode.key_source.as_ref());
    matches!(network_secret, SecretInput::Keep)
        && current.is_some_and(|old| old.network_name == spec.network_name)
        && matches!(
            (source, old_source),
            (None, None)
                | (Some(KeySource::OwnKeys(_)), Some(KeySource::OwnKeys(_)))
                | (
                    Some(KeySource::Credential(_)),
                    Some(KeySource::Credential(_))
                )
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use etd_contract::v1::{CredentialJoin, OwnKeys, SecureMode};

    #[test]
    fn keep_requires_current_matching_source_identity_and_an_explicit_choice() {
        let caps = vec![capability::CONFIG_SECURE_MODE.to_owned()];
        let spec = NetworkSpec {
            network_name: "network".into(),
            secure_mode: Some(SecureMode {
                key_source: Some(KeySource::OwnKeys(OwnKeys::default())),
            }),
            ..Default::default()
        };
        let choices = ExtendedSecretInputs {
            private_key: Some(SecretInput::Keep),
            public_key: Some(SecretInput::Keep),
            ..Default::default()
        };
        assert!(choices.valid_for(&spec, &caps, Some(&spec), &SecretInput::Keep));
        assert!(!choices.valid_for(&spec, &caps, None, &SecretInput::Keep));
        assert!(!choices.valid_for(&spec, &caps, Some(&spec), &SecretInput::Clear));
        let changed_source = NetworkSpec {
            secure_mode: Some(SecureMode {
                key_source: Some(KeySource::Credential(CredentialJoin::default())),
            }),
            ..spec.clone()
        };
        assert!(!choices.valid_for(&spec, &caps, Some(&changed_source), &SecretInput::Keep));
        assert!(!ExtendedSecretInputs::default().valid_for(
            &spec,
            &caps,
            Some(&spec),
            &SecretInput::Keep
        ));
    }
    #[test]
    fn acl_declarations_require_explicit_unique_same_group_keep_or_nonempty_set() {
        use etd_contract::v1::{AclDeclaration, AclPolicy};
        let caps = vec![capability::CONFIG_ACL.to_owned()];
        let mut spec = NetworkSpec {
            network_name: "mesh".into(),
            acl: Some(AclPolicy {
                declares: vec![AclDeclaration {
                    name: "group".into(),
                    ..Default::default()
                }],
                ..Default::default()
            }),
            ..Default::default()
        };
        let mut choices = ExtendedSecretInputs::default();
        assert!(!choices.valid_for(&spec, &caps, Some(&spec), &SecretInput::Keep));
        choices.acl.insert("group".into(), AclSecretInput::Keep);
        assert!(choices.valid_for(&spec, &caps, Some(&spec), &SecretInput::Keep));
        assert!(!choices.valid_for(&spec, &caps, None, &SecretInput::Keep));
        assert!(!choices.valid_for(&spec, &caps, Some(&spec), &SecretInput::Clear));
        let mut other = spec.clone();
        other.acl.as_mut().unwrap().declares[0].name = "other".into();
        assert!(!choices.valid_for(&spec, &caps, Some(&other), &SecretInput::Keep));
        choices
            .acl
            .insert("group".into(), AclSecretInput::Set(Secret::new("")));
        assert!(!choices.valid_for(&spec, &caps, None, &SecretInput::Clear));
        let synthetic = crate::new_instance_id().0;
        choices.acl.insert(
            "group".into(),
            AclSecretInput::Set(Secret::new(synthetic.clone())),
        );
        assert!(choices.valid_for(&spec, &caps, None, &SecretInput::Clear));
        assert!(!format!("{choices:?}").contains(&synthetic));
        choices.write_into(&mut spec);
        assert_eq!(
            spec.acl.as_ref().unwrap().declares[0].secret.as_deref(),
            Some(synthetic.as_str())
        );
        let duplicate = spec.acl.as_ref().unwrap().declares[0].clone();
        spec.acl.as_mut().unwrap().declares.push(duplicate);
        assert!(!choices.valid_for(&spec, &caps, None, &SecretInput::Clear));
    }
}
