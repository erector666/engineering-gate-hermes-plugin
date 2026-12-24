"""Disposable real Hermes 1.0.3 Stage-2 dispatch harness for lifecycle tests."""
from __future__ import annotations

import json
import os
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "engineering-gate"))
sys.path.insert(0, str(ROOT / "legacy" / "hermes_v0214"))

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from hermes_cli.plugins import get_plugin_manager
from hermes_cli.plugins_manifest import PluginManifest
from tools.registry import registry
import model_tools
from stage2_fixture import seed_approved_fixture
from gateway.config import GatewayConfig, PlatformConfig, Platform
from gateway.session import SessionSource, SessionStore
from plugins.platforms.telegram.adapter import TelegramAdapter
from gateway import session_context
from tools import approval_context
from engineering_gate_core.mutation_authority import ReviewerKeyRegistry
from engineering_gate_core.workflow import mutation_argument_digest, canonical_mutation_proposal_digest
from engineering_gate_core.signed_authorization import (
    ReviewerPublicKey, SignedMutationVerdict, DOMAIN_PREFIX, canonical_signed_verdict,
)


@dataclass
class DispatchHarness:
    home: Path
    workspace: Path
    routes: SessionStore
    entry: object
    fixture: object
    manager: object
    adapter: object
    provider: object
    intercepted: list
    native_calls: list
    _write_entry: object
    _native_handler: object

    @property
    def sidecar(self):
        return self.adapter.approval_sidecar

    def set_provider(self, provider):
        self.adapter._reviewer_verdict_provider = provider

    def core_module(self, module):
        import importlib
        return importlib.import_module(
            self.manager._plugins['engineering-gate'].module.__name__
            + '.engineering_gate_core.' + module
        )

    def dispatch(self, args=None):
        return model_tools.handle_function_call(
            'write_file', args or {'path': 'A', 'content': 'approved bytes'},
            task_id='task-stage2', session_id=self.entry.session_id, turn_id='turn-stage2',
            tool_call_id='call-stage2', api_request_id='request-stage2')

    def close(self):
        self._write_entry.handler = self._native_handler


def create_harness(*, final_path='B', verify_exit=0, content='approved bytes'):
    home = Path(os.environ['HERMES_HOME']); home.mkdir(parents=True, exist_ok=True)
    workspace = Path(os.environ['WORKSPACE']); workspace.mkdir(parents=True, exist_ok=True)
    routes = SessionStore(home / 'sessions', GatewayConfig())
    telegram = TelegramAdapter(PlatformConfig()); telegram._session_store = routes
    source = SessionSource(platform=Platform.TELEGRAM, chat_id='42', user_id='42', chat_type='dm')
    entry = routes.get_or_create_session(source)
    fixture = seed_approved_fixture(home, workspace, session_id=entry.session_id,
                                   task_id='task-stage2', user_id=42, chat_id=42,
                                   verify_exit=verify_exit)
    session_context.set_session_vars(platform='telegram', chat_type='dm', chat_id='42', user_id='42',
                                     session_key=entry.session_key, session_id=entry.session_id, profile='default')
    approval_context._approval_session_id.set(entry.session_id)
    approval_context._approval_turn_id.set('turn-stage2')
    approval_context._approval_tool_call_id.set('call-stage2')

    private = Ed25519PrivateKey.generate()
    public = private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    ReviewerKeyRegistry(fixture.store).register_reviewer_key(
        ReviewerPublicKey('stage2-key', 'stage2-reviewer', 'test-provider', public))
    manager = get_plugin_manager()
    manager._load_plugin(PluginManifest(name='engineering-gate', version='0.1.0',
                                        path=os.environ['PLUGIN_PATH'], source='project'))
    loaded = manager._plugins['engineering-gate']
    assert not loaded.error, loaded.error
    middleware = manager._middleware['tool_execution']
    assert len(middleware) == 1, middleware
    adapter = getattr(middleware[0], '__self__', None)
    assert adapter is not None, 'registered middleware is not bound to Gate adapter instance'
    assert hasattr(adapter, '_reviewer_verdict_provider'), 'Gate adapter lacks reviewer provider seam'

    signed_authorization = __import__(
        loaded.module.__name__ + '.engineering_gate_core.signed_authorization', fromlist=['*']
    )

    class OneShotReviewer:
        used = False
        def __call__(self, task_id, proposal):
            assert not self.used, 'review provider is one-shot'; self.used = True
            assert task_id == 'task-stage2'
            assert proposal.operation.kind.value == 'write' and proposal.operation.target == final_path
            assert proposal.argument_digest == mutation_argument_digest(content)
            state = fixture.store.load(task_id)
            payload = {'schema_version': 1, 'signature_algorithm': 'Ed25519', 'key_id': 'stage2-key',
                'review_id': 'stage2-review', 'reviewer_id': 'stage2-reviewer',
                'reviewer_provider': 'test-provider', 'implementer_id': 'engineering-gate-hermes',
                'task_id': task_id, 'plan_revision': int(state.revision), 'plan_digest': str(state.plan_digest),
                'proposal_digest': canonical_mutation_proposal_digest(proposal), 'verdict': 'approve',
                'reviewed_at': datetime.now(timezone.utc).replace(microsecond=0).strftime('%Y-%m-%dT%H:%M:%SZ')}
            encoded = canonical_signed_verdict(payload)
            return signed_authorization.SignedMutationVerdict(
                encoded, private.sign(signed_authorization.DOMAIN_PREFIX + encoded))
    provider = OneShotReviewer()

    write_entry = registry.get_entry('write_file', scope=str(home)); assert write_entry
    native_calls = []; native_handler = write_entry.handler
    def forbidden(*args, **kwargs):
        native_calls.append((args, kwargs)); raise AssertionError('native write_file invoked')
    write_entry.handler = forbidden
    return DispatchHarness(home, workspace, routes, entry, fixture, manager, adapter, provider,
                           [], native_calls, write_entry, native_handler)
