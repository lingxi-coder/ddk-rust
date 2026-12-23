// Reduced from LingXi `harness-runtime/crates/core/src/host/effort_table.rs`: only the check of a
// key.
//! Names every JavaScript object already has.

#[must_use]
pub fn object_prototype_key(key: &str) -> bool {
    matches!(
        key,
        "__defineGetter__"
            | "__defineSetter__"
            | "__lookupGetter__"
            | "__lookupSetter__"
            | "__proto__"
            | "constructor"
            | "hasOwnProperty"
            | "isPrototypeOf"
            | "propertyIsEnumerable"
            | "toLocaleString"
            | "toString"
            | "valueOf"
    )
}
