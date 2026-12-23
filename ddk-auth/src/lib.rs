// Modified for DDK from ADK-Rust 77ec8a22 (crate name, forwards whether a call may overlap
// others).
//! # ddk-auth
//!
//! Access control and authentication for ADK-Rust.
//!
//! ## Overview
//!
//! This crate provides access control for agents and tools:
//!
//! - [`Permission`] - Tool and agent permissions
//! - [`Role`] - Role with allow/deny rules
//! - [`AccessControl`] - Permission checking
//! - [`AuthMiddleware`] / [`ProtectedTool`] - Role-based tool protection
//! - [`ScopeGuard`] - Declarative scope-based tool authorization
//! - [`AuditSink`] - Audit logging trait; [`FileAuditSink`] writes JSONL
//! - [`SecretCredentialBroker`] - Audience-bound tokens for an agent's outbound calls
//!
//! ## Features
//!
//! - `sso` - Enable SSO/OAuth/OIDC support
//! - `auth-bridge` - Enable JWT request context extraction for `adk-server`
//! - `aws-secrets` - Enable AWS Secrets Manager provider
//! - `azure-keyvault` - Enable Azure Key Vault provider
//! - `gcp-secrets` - Enable GCP Secret Manager provider
//! - `postgres-audit` - PostgreSQL audit sink
//! - `otlp-audit` - OpenTelemetry audit sink
//! - `signed-audit` - Signed, Merkle-hashed audit log (`signed_audit`)
//! - `token-exchange` - RFC 8693 token exchange broker (`TokenExchangeBroker`)
//! - `web-bot-auth` - Web Bot Auth request signatures, signer and verifier (`web_bot_auth`)
//! - `agent-federation` - OIDC issuer for agents, AWS, Google Cloud and Microsoft Entra
//!   exchanges, and inbound cloud agent tokens (`federation`); implies `sso`
//!
//! ## Quick Start
//!
//! ```rust
//! use ddk_auth::{AccessControl, Permission, Role};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let admin = Role::new("admin")
//!     .allow(Permission::AllTools)
//!     .allow(Permission::AllAgents);
//!
//! let user = Role::new("user")
//!     .allow(Permission::Tool("search".into()))
//!     .deny(Permission::Tool("code_exec".into()));
//!
//! let ac = AccessControl::builder()
//!     .role(admin)
//!     .role(user)
//!     .assign("alice@example.com", "admin")
//!     .build()?;
//!
//! ac.check("alice@example.com", &Permission::AllTools)?;
//! assert!(ac.check("bob@example.com", &Permission::AllTools).is_err());
//! # Ok(())
//! # }
//! ```

mod access_control;
mod audit;
mod audit_pseudonyms;
mod broker;
mod error;
// Keep the generic and dynamic RBAC and scope wrappers in sync. Only
// execution itself is wrapper-specific.
macro_rules! forward_tool_metadata {
    ($self_ident:ident => $inner:expr) => {
        fn name(&self) -> &str {
            let $self_ident = self;
            ($inner).name()
        }

        fn description(&self) -> &str {
            let $self_ident = self;
            ($inner).description()
        }

        fn enhanced_description(&self) -> String {
            let $self_ident = self;
            ($inner).enhanced_description()
        }

        fn is_long_running(&self) -> bool {
            let $self_ident = self;
            ($inner).is_long_running()
        }

        fn parameters_schema(&self) -> Option<Value> {
            let $self_ident = self;
            ($inner).parameters_schema()
        }

        fn response_schema(&self) -> Option<Value> {
            let $self_ident = self;
            ($inner).response_schema()
        }

        fn required_scopes(&self) -> &[&str] {
            let $self_ident = self;
            ($inner).required_scopes()
        }

        fn effect(&self) -> ddk_core::ToolEffect {
            let $self_ident = self;
            ($inner).effect()
        }

        fn egress(&self, args: &Value) -> ddk_core::egress::ToolEgress {
            let $self_ident = self;
            ($inner).egress(args)
        }

        fn approval_evidence(&self, args: &Value) -> Vec<ddk_core::Evidence> {
            let $self_ident = self;
            ($inner).approval_evidence(args)
        }

        fn batch_group(&self) -> Option<ddk_core::BatchGroup> {
            let $self_ident = self;
            ($inner).batch_group()
        }

        fn annotations(&self) -> Option<&Value> {
            let $self_ident = self;
            ($inner).annotations()
        }

        fn origin(&self) -> &str {
            let $self_ident = self;
            ($inner).origin()
        }

        fn timeout_override(&self) -> Option<Option<std::time::Duration>> {
            let $self_ident = self;
            ($inner).timeout_override()
        }

        fn declaration(&self) -> Value {
            let $self_ident = self;
            ($inner).declaration()
        }

        fn is_builtin(&self) -> bool {
            let $self_ident = self;
            ($inner).is_builtin()
        }

        fn is_read_only(&self) -> bool {
            let $self_ident = self;
            ($inner).is_read_only()
        }

        fn is_concurrency_safe(&self) -> bool {
            let $self_ident = self;
            ($inner).is_concurrency_safe()
        }

        fn may_overlap(&self, args: &Value) -> bool {
            let $self_ident = self;
            ($inner).may_overlap(args)
        }

        fn is_agent_delegation(&self) -> bool {
            let $self_ident = self;
            ($inner).is_agent_delegation()
        }
    };
}
pub(crate) use forward_tool_metadata;
mod middleware;
mod permission;
mod role;
pub mod scope;
/// Tokens that carry a visitor id between a site and its visitors.
pub mod visitor;

#[cfg(feature = "auth-bridge")]
pub mod auth_bridge;

#[cfg(any(feature = "sso", feature = "token-exchange"))]
mod http;

// SSO module (feature-gated)
#[cfg(feature = "sso")]
pub mod sso;

// Cloud secret manager integration
pub mod secrets;

#[cfg(feature = "token-exchange")]
mod token_exchange;

// Enterprise audit sinks (feature-gated)
#[cfg(feature = "otlp-audit")]
pub mod audit_otlp;
#[cfg(feature = "postgres-audit")]
pub mod audit_postgres;
#[cfg(feature = "agent-federation")]
pub mod federation;
#[cfg(feature = "signed-audit")]
pub mod signed_audit;
#[cfg(feature = "web-bot-auth")]
pub mod web_bot_auth;

pub use access_control::{AccessControl, AccessControlBuilder};
pub use audit::{
    AuditEvent, AuditEventType, AuditFailureMode, AuditFilter, AuditOutcome, AuditSink,
    FileAuditSink, InMemoryAuditSink,
};
pub use audit_pseudonyms::PseudonymousAuditSink;
pub use broker::SecretCredentialBroker;
pub use error::{AccessDenied, AuthError};
pub use middleware::{AuthMiddleware, ProtectedTool, ProtectedToolDyn, ToolExt};
pub use permission::Permission;
pub use role::Role;
pub use scope::{
    ContextScopeResolver, ScopeDenied, ScopeGuard, ScopeResolver, ScopeToolExt, ScopedTool,
    ScopedToolDyn, StaticScopeResolver, check_scopes,
};
pub use visitor::{VISITOR_COOKIE, VisitorTokens};

#[cfg(feature = "auth-bridge")]
pub use auth_bridge::{JwtRequestContextExtractor, JwtRequestContextExtractorBuilder};

#[cfg(feature = "token-exchange")]
pub use token_exchange::{SubjectToken, SubjectTokenSource, TokenExchangeBroker};

#[cfg(feature = "otlp-audit")]
pub use audit_otlp::OtlpAuditSink;
#[cfg(feature = "postgres-audit")]
pub use audit_postgres::PostgresAuditSink;

/// Matching ADK types for brokers, tools and request context extractors.
pub use ddk_core as core;

#[cfg(feature = "graph")]
mod node;
#[cfg(feature = "graph")]
pub use node::{AuthNode, with_identity};
