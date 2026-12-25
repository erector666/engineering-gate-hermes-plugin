import os
import threading
from datetime import datetime, timezone

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

pytestmark = pytest.mark.skipif(os.name != "nt", reason="native Windows only")


class Backend:
    def review(self, request, inspector):
        assert inspector.list(".") == ["a.txt"]
        assert inspector.read("a.txt") == "hello"
        return {"verdict": "approve", "findings": []}


class Inspector:
    def list(self, path="."):
        return ["a.txt"]

    def read(self, path, offset=0, limit=65536):
        return "hello"


def test_windows_reviewer_transport_signs_review(tmp_path):
    from engineering_gate_core.review_provider import ReviewRequest, ReviewerProviderIdentity
    from engineering_gate_core.review_evidence import verify_signed_milestone_review
    from engineering_gate_core.signed_authorization import ReviewerPublicKey
    from engineering_gate_daemon.review_provider import SocketReviewProvider
    from engineering_gate_platform.windows import WindowsAuthorityPlatform
    from reviewer_service.milestone_service import MilestoneReviewService, ModelBackend, serve_milestone_reviews

    class ServiceBackend(ModelBackend):
        def review(self, request, inspector):
            return Backend().review(request, inspector)

    platform = WindowsAuthorityPlatform()
    identity = platform.current_identity()
    review_dir = tmp_path / "reviewer"
    platform.ensure_private_dir(review_dir, identity=identity, mode=0o700)
    path = str(review_dir / "review.pipe")
    key = Ed25519PrivateKey.generate()
    pub = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    provider_identity = ReviewerProviderIdentity("k1", "reviewer", "deployment-backend")
    service = MilestoneReviewService(identity=provider_identity, private_key=key, backend=ServiceBackend())
    stop = threading.Event()
    thread = threading.Thread(
        target=serve_milestone_reviews, args=(path, service),
        kwargs={"authorized_daemon_uid": identity.sid, "stop_event": stop}, daemon=True)
    thread.start()
    try:
        provider = SocketReviewProvider(path, provider_identity, expected_uid=identity.sid, timeout_seconds=30)
        req = ReviewRequest("plan_review", "task", 1, "a" * 64, "b" * 64, "c" * 64, "high", "p1", {})
        signed = provider.review(req, Inspector())
        record = ReviewerPublicKey("k1", "reviewer", "deployment-backend", pub)
        verified = verify_signed_milestone_review(signed, record, now=datetime.now(timezone.utc))
        assert verified.verdict == "approve" and verified.task_id == "task"
    finally:
        stop.set()
        thread.join(timeout=30)
