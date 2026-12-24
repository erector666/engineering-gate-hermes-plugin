import tempfile
import unittest
from pathlib import Path

from engineering_gate_core.governance_policy import RiskLevel
from engineering_gate_core.operations_policy import TaskBudget
from engineering_gate_daemon.operations_store import OperationsStore


class BillingReconciliationTests(unittest.TestCase):
    def make_store(self, directory):
        store = OperationsStore(Path(directory) / 'operations.sqlite3')
        store.ensure_task('task', 1, 'a' * 64, RiskLevel.LOW,
                          TaskBudget(max_model_calls=5, max_tokens=100, max_cost_usd=10))
        return store

    def reserve(self, store, request_id):
        return store.reserve_model_call('task', binding=(1, 'a' * 64), request_id=request_id,
                                        reserved_tokens=20, reserved_cost=2)

    def test_under_reservation_reconciliation_summary_and_deltas(self):
        with tempfile.TemporaryDirectory() as directory:
            store = self.make_store(directory)
            self.reserve(store, 'r1')
            store.reconcile_model_call('r1', tokens=12, cost_usd=1.25,
                                       token_measurement='measured', cost_measurement='estimated')
            summary = store.billing_reconciliation('task')
            self.assertEqual(summary['reservation'], {'count': 1, 'calls': 1, 'tokens': 20, 'cost_usd': 2.0})
            self.assertEqual(summary['reconciled_usage']['tokens'], 12)
            self.assertEqual(summary['reconciled_usage']['cost_usd'], 1.25)
            self.assertEqual(summary['reconciled_usage']['token_measurement_counts']['measured'], 1)
            self.assertEqual(summary['reconciled_usage']['cost_measurement_counts']['estimated'], 1)
            self.assertEqual(summary['deltas'], {'tokens': -8, 'cost_usd': -0.75})
            self.assertEqual(summary['overrun_event_count'], 0)

    def test_overrun_event_records_reported_tokens_and_cost(self):
        with tempfile.TemporaryDirectory() as directory:
            store = self.make_store(directory)
            self.reserve(store, 'r1')
            store.reconcile_model_call('r1', tokens=21, cost_usd=2.5,
                                       token_measurement='measured', cost_measurement='measured')
            events = [event for event in store.telemetry('task') if event['event'] == 'billing_overrun']
            self.assertEqual(len(events), 1)
            self.assertEqual(events[0]['payload']['reported_tokens'], 21)
            self.assertEqual(events[0]['payload']['reported_cost_usd'], 2.5)
            summary = store.billing_reconciliation('task')
            self.assertEqual(summary['deltas'], {'tokens': 1, 'cost_usd': 0.5})
            self.assertEqual(summary['overrun_event_count'], 1)
            self.assertEqual(store.state('task')['tokens'], 21)

    def test_unavailable_usage_uses_reservation_without_overrun(self):
        with tempfile.TemporaryDirectory() as directory:
            store = self.make_store(directory)
            self.reserve(store, 'r1')
            store.reconcile_model_call('r1', tokens=1000, cost_usd=100,
                                       token_measurement='unavailable', cost_measurement='unavailable')
            summary = store.billing_reconciliation('task')
            self.assertEqual(summary['reconciled_usage']['tokens'], 20)
            self.assertEqual(summary['reconciled_usage']['cost_usd'], 2.0)
            self.assertEqual(summary['deltas'], {'tokens': 0, 'cost_usd': 0.0})
            self.assertEqual(summary['overrun_event_count'], 0)
            self.assertEqual(store.state('task')['tokens'], 20)


if __name__ == '__main__':
    unittest.main()
