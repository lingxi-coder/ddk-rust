// Modified for DDK from ADK-Rust 77ec8a22 (crate name).
//! SSO and OAuth/OIDC integration for ddk-auth.
//!
//! This module provides JWT validation, OIDC provider support, and SSO integration.
//!
//! # Features
//!
//! Enable the `sso` feature to use these modules:
//!
//! ```toml
//! [dependencies]
//! ddk-auth = { path = "../ddk-auth", features = ["sso"] }
//! ```
//!
//! # Quick Start
//!
//! ```rust,ignore
//! use ddk_auth::sso::{GoogleProvider, TokenValidator};
//!
//! let provider = GoogleProvider::new("your-client-id");
//! let claims = provider.validate(token).await?;
//! println!("User: {}", claims.sub);
//! ```

mod algorithm;
mod claims;
mod error;
mod jwks;
mod mapper;
mod sso_access;
#[cfg(all(test, feature = "sso"))]
mod test_issuer;
mod validator;

pub use algorithm::JwtAlgorithm;
pub use claims::{Audience, TokenClaims};
pub use error::TokenError;
pub use jwks::JwksCache;
pub use mapper::{ClaimsMapper, ClaimsMapperBuilder, UserIdClaim};
pub use sso_access::{SsoAccessControl, SsoAccessControlBuilder, SsoError};
pub use validator::{JwtValidator, JwtValidatorBuilder, TokenValidator};

// Re-export providers when available
#[cfg(feature = "sso")]
mod providers;
#[cfg(feature = "sso")]
pub use providers::*;
