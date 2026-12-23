// Reduced from LingXi `harness-runtime/crates/mcp/src/server_name.rs`: only what the tools here use.
//! Authored MCP server-name identity, independent of Rust registry handles.
use lingxi_core::types::utf16_json::Utf16JsonProjection;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Exact JavaScript UTF-16 server name. `as_str` is a display projection;
/// identity and hook serialization always use the original code units.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct McpServerName {
    units: Vec<u16>,
    display: String,
    storage_identity: String,
}

impl McpServerName {
    /// Construct an authored name, including isolated surrogate code units.
    #[must_use]
    pub fn from_utf16(units: Vec<u16>) -> Self {
        let display = String::from_utf16_lossy(&units);
        let storage_identity = String::from_utf16(&units).unwrap_or_else(|_| {
            let mut key = String::from("utf16-");
            for unit in &units {
                use std::fmt::Write as _;
                let _ = write!(&mut key, "{unit:04x}");
            }
            key
        });
        Self {
            units,
            display,
            storage_identity,
        }
    }
    /// Display-safe text; never use this projection for identity comparisons.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.display
    }
    /// Exact authored code units, used for native string equality.
    #[must_use]
    pub fn utf16_units(&self) -> &[u16] {
        &self.units
    }
    /// Stable name within the separately selected scalar/raw credential
    /// namespace. Raw units never depend on an allocated registry handle.
    pub fn storage_identity(&self) -> &str {
        &self.storage_identity
    }
    /// The native model-facing normalization. Replacing an isolated unit by
    /// one display replacement character preserves this ASCII unit mapper.
    #[must_use]
    pub fn normalized(&self) -> String {
        crate::normalization::normalize_name_for_mcp(&self.display)
    }
}
impl From<String> for McpServerName {
    fn from(display: String) -> Self {
        Self {
            units: display.encode_utf16().collect(),
            storage_identity: display.clone(),
            display,
        }
    }
}
impl From<&str> for McpServerName {
    fn from(value: &str) -> Self {
        value.to_owned().into()
    }
}
impl From<&String> for McpServerName {
    fn from(value: &String) -> Self {
        value.as_str().into()
    }
}
impl std::fmt::Display for McpServerName {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.display)
    }
}
impl Serialize for McpServerName {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let source = Utf16JsonProjection::root_string(self.display.clone(), self.units.clone())
            .map_err(serde::ser::Error::custom)?
            .to_json_string()
            .map_err(serde::ser::Error::custom)?;
        serde_json::value::RawValue::from_string(source)
            .map_err(serde::ser::Error::custom)?
            .serialize(serializer)
    }
}
impl<'de> Deserialize<'de> for McpServerName {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = Box::<serde_json::value::RawValue>::deserialize(deserializer)?;
        let value = Utf16JsonProjection::parse(raw.get()).map_err(serde::de::Error::custom)?;
        let units = value
            .string_units("")
            .ok_or_else(|| serde::de::Error::custom("MCP server name must be a string"))?;
        Ok(Self::from_utf16(units))
    }
}
