use std::{collections::BTreeMap, sync::Arc};

use sdk_auth_error::AuthError;

use crate::{ProviderAdapter, ProviderDescriptor};

struct RegisteredProvider {
    descriptor: ProviderDescriptor,
    adapter: Arc<dyn ProviderAdapter>,
}

/// Validated provider selection module shared by server orchestration layers.
#[derive(Default)]
pub struct ProviderRegistry {
    providers: BTreeMap<String, RegisteredProvider>,
}

impl ProviderRegistry {
    /// Creates an empty registry.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            providers: BTreeMap::new(),
        }
    }

    /// Registers one descriptor and adapter after preventing provider mix-up.
    pub fn register(
        &mut self,
        descriptor: ProviderDescriptor,
        adapter: Arc<dyn ProviderAdapter>,
    ) -> Result<(), AuthError> {
        let id = descriptor.id().as_str();
        if id != adapter.provider_id() || self.providers.contains_key(id) {
            return Err(AuthError::invalid_input());
        }
        self.providers.insert(
            id.to_owned(),
            RegisteredProvider {
                descriptor,
                adapter,
            },
        );
        Ok(())
    }

    /// Returns provider metadata without exposing adapter implementation details.
    #[must_use]
    pub fn descriptor(&self, id: &str) -> Option<&ProviderDescriptor> {
        self.providers.get(id).map(|entry| &entry.descriptor)
    }

    /// Resolves the adapter selected by a previously validated provider key.
    #[must_use]
    pub fn adapter(&self, id: &str) -> Option<&dyn ProviderAdapter> {
        self.providers.get(id).map(|entry| entry.adapter.as_ref())
    }

    /// Iterates over descriptors in deterministic provider-key order.
    pub fn descriptors(&self) -> impl ExactSizeIterator<Item = &ProviderDescriptor> {
        self.providers.values().map(|entry| &entry.descriptor)
    }

    /// Returns the number of configured providers.
    #[must_use]
    pub fn len(&self) -> usize {
        self.providers.len()
    }

    /// Returns whether no providers are configured.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.providers.is_empty()
    }
}
