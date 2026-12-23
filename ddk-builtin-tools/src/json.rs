//! Between DDK's JSON and LingXi's, whose texts are UTF-16 as in JavaScript.

use lingxi_core::types::utf16_json::Utf16JsonProjection;
use serde_json::Value;

/// `value` as LingXi's tools take it.
pub(crate) fn projection(value: &Value) -> Option<Utf16JsonProjection> {
    Utf16JsonProjection::from_serde_value(value).ok()
}

/// What LingXi's tools give, as DDK takes it.
pub(crate) fn value(projection: &Utf16JsonProjection) -> Value {
    // The limit is for arrays with holes, which get filled. None of the tools makes one.
    projection.try_to_serde_value_with_array_budget(1 << 20).unwrap_or_default()
}

/// The text that `projection` is; empty when it is something else.
pub(crate) fn text(projection: &Utf16JsonProjection) -> String {
    String::from_utf16_lossy(&projection.string_units("").unwrap_or_default())
}
