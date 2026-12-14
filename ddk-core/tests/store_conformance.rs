// Modified for DDK from ADK-Rust 77ec8a22 (crate name).
//! The in-memory stores pass the same conformance suites as every durable backend.

use std::sync::Arc;

use ddk_core::conformance::{
    ActionLedgerHarness, ApprovalStoreHarness, GovernanceStateStoreHarness, LeaseStoreHarness,
    RunStoreHarness, ScheduleStoreHarness, SpendLedgerHarness, SpendLedgerSetup,
};
use ddk_core::{
    ActionLedger, ApprovalStore, Clock, DurableRunStore, GovernanceStateStore,
    InMemoryActionLedger, InMemoryApprovalStore, InMemoryGovernanceStateStore, InMemoryLeaseStore,
    InMemoryRunStore, InMemoryScheduleStore, InMemorySpendLedger, LeaseStore, ScheduleStore,
    SpendLedger, async_trait,
};

struct InMemorySpend;

#[async_trait]
impl SpendLedgerHarness for InMemorySpend {
    async fn open(&self, setup: SpendLedgerSetup) -> Arc<dyn SpendLedger> {
        Arc::new(
            InMemorySpendLedger::new(setup.limits)
                .with_reservation_ttl(setup.reservation_ttl)
                .with_clock(setup.clock),
        )
    }

    fn is_durable(&self) -> bool {
        false
    }
}

#[derive(Default)]
struct InMemoryActions(Arc<InMemoryActionLedger>);

#[async_trait]
impl ActionLedgerHarness for InMemoryActions {
    async fn open(&self) -> Arc<dyn ActionLedger> {
        self.0.clone()
    }
}

#[derive(Default)]
struct InMemoryApprovals(Arc<InMemoryApprovalStore>);

#[async_trait]
impl ApprovalStoreHarness for InMemoryApprovals {
    async fn open(&self) -> Arc<dyn ApprovalStore> {
        self.0.clone()
    }
}

mod spend {
    ddk_core::spend_ledger_conformance_tests!(harness = super::InMemorySpend);
}

mod actions {
    ddk_core::action_ledger_conformance_tests!(harness = super::InMemoryActions::default());
}

mod approvals {
    ddk_core::approval_store_conformance_tests!(harness = super::InMemoryApprovals::default());
}

mod approval_service {
    ddk_core::approval_service_conformance_tests!(harness = super::InMemoryApprovals::default());
}

struct InMemoryLeases;

#[async_trait]
impl LeaseStoreHarness for InMemoryLeases {
    async fn open(&self, clock: Arc<dyn Clock>) -> Arc<dyn LeaseStore> {
        Arc::new(InMemoryLeaseStore::new().with_clock(clock))
    }

    fn is_durable(&self) -> bool {
        false
    }
}

struct InMemoryRuns;

#[async_trait]
impl RunStoreHarness for InMemoryRuns {
    async fn open(&self, clock: Arc<dyn Clock>) -> Arc<dyn DurableRunStore> {
        Arc::new(InMemoryRunStore::new().with_clock(clock))
    }

    fn is_durable(&self) -> bool {
        false
    }
}

struct InMemorySchedules;

#[async_trait]
impl ScheduleStoreHarness for InMemorySchedules {
    async fn open(&self) -> Arc<dyn ScheduleStore> {
        Arc::new(InMemoryScheduleStore::new())
    }

    fn is_durable(&self) -> bool {
        false
    }
}

struct InMemoryGovernance;

#[async_trait]
impl GovernanceStateStoreHarness for InMemoryGovernance {
    async fn open(&self, clock: Arc<dyn Clock>) -> Arc<dyn GovernanceStateStore> {
        Arc::new(InMemoryGovernanceStateStore::new().with_clock(clock))
    }

    fn is_durable(&self) -> bool {
        false
    }
}

mod leases {
    ddk_core::lease_store_conformance_tests!(harness = super::InMemoryLeases);
}

mod runs {
    ddk_core::run_store_conformance_tests!(harness = super::InMemoryRuns);
}

mod schedules {
    ddk_core::schedule_store_conformance_tests!(harness = super::InMemorySchedules);
}

mod governance {
    ddk_core::governance_state_store_conformance_tests!(harness = super::InMemoryGovernance);
}

#[derive(Default)]
struct InMemoryAuditLog(ddk_core::audit_log::InMemoryAuditLogStore);

#[async_trait]
impl ddk_core::conformance::AuditLogStoreHarness for InMemoryAuditLog {
    async fn open(&self) -> Arc<dyn ddk_core::audit_log::AuditLogStore> {
        Arc::new(self.0.clone())
    }
}

mod audit_log {
    ddk_core::audit_log_store_conformance_tests!(harness = super::InMemoryAuditLog::default());
}

#[derive(Default)]
struct InMemorySubjects(ddk_core::subject::InMemorySubjectRegistry);

#[async_trait]
impl ddk_core::conformance::SubjectRegistryHarness for InMemorySubjects {
    async fn open(&self, clock: Arc<dyn Clock>) -> Arc<dyn ddk_core::subject::SubjectRegistry> {
        Arc::new(self.0.clone().with_clock(clock))
    }
}

mod subject_registry {
    ddk_core::subject_registry_conformance_tests!(harness = super::InMemorySubjects::default());
}

#[derive(Default)]
struct InMemoryConsent(ddk_core::subject::InMemoryConsentStore);

#[async_trait]
impl ddk_core::conformance::ConsentStoreHarness for InMemoryConsent {
    async fn open(&self) -> Arc<dyn ddk_core::subject::ConsentStore> {
        Arc::new(self.0.clone())
    }
}

mod consent_store {
    ddk_core::consent_store_conformance_tests!(harness = super::InMemoryConsent::default());
}
