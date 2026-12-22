// Modified for DDK from ADK-Rust 77ec8a22 (crate name).
//! Concurrent `migrate` calls on the MongoDB and Neo4j session services, as replicas that
//! start together make them, against live servers.
//!
//! Each test opens several services, each with its own client, and migrates them at once;
//! every call succeeds and the registry records each version once. MongoDB gets a new
//! database per run. Neo4j Community has one database, so its schema rules are new only on
//! a new server; the nightly `durable-stores` job runs these tests before any other suite
//! migrates the session schema.
//!
//! ```bash
//! MONGODB_URL=mongodb://localhost:27017 NEO4J_PASSWORD=secret \
//!   cargo nextest run -p ddk-session --features mongodb,neo4j --run-ignored only \
//!   --test concurrent_migrate_tests
//! ```
