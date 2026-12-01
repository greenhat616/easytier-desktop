//! Write-only choices for contract 1.1. Never part of a saved profile or spec.
use crate::SecretInput;
use etd_contract::{NetworkSpec, capability, v1::secure_mode::KeySource};
use std::{collections::BTreeMap, fmt};

#[derive(Clone, Default, PartialEq, Eq)]
pub struct ExtendedSecretInputs {
    pub private_key: Option<SecretInput>,
    pub public_key: Option<SecretInput>,
    pub credential: Option<SecretInput>,
    pub managed: BTreeMap<String, SecretInput>,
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
        let old_source = current
            .and_then(|spec| spec.secure_mode.as_ref())
            .and_then(|mode| mode.key_source.as_ref());
        // The host only retains material within the same identity and source.
        // Check current actor state, not just the snapshot the editor opened.
        let same = matches!(network_secret, SecretInput::Keep)
            && current.is_some_and(|old| old.network_name == spec.network_name)
            && matches!(
                (source, old_source),
                (None, None)
                    | (Some(KeySource::OwnKeys(_)), Some(KeySource::OwnKeys(_)))
                    | (
                        Some(KeySource::Credential(_)),
                        Some(KeySource::Credential(_))
                    )
            );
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
    }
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
}
