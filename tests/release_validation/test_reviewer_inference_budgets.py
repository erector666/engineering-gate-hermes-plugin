import json

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from engineering_gate_core.review_provider import ReviewRequest, ReviewerProviderIdentity
from reviewer_service.milestone_service import ChatCompletionsBackend, MilestoneReviewService


class Response:
    def __init__(self, obj): self.raw = json.dumps(obj).encode()
    def __enter__(self): return self
    def __exit__(self, *args): pass
    def read(self, n): return self.raw


class Inspector:
    def list(self, path): return []
    def read(self, path, offset, limit): return ""
    def search(self, query, path, max_results): return []
    def diff(self, path): return ""


def request(packet=None, limits=None):
    return ReviewRequest("plan_review", "task", 1, "a" * 64, "b" * 64, None,
                         "high", "p1", packet or {"file": "untrusted"}, limits)


def backend(tmp_path, replies, *, input_price=None, output_price=None):
    key = tmp_path / "key"
    key.write_text("test-key")
    key.chmod(0o600)
    class Opener:
        def __init__(self): self.calls = 0
        def __call__(self, req, timeout):
            self.calls += 1
            reply = replies.pop(0)
            return Response(reply)
    opener = Opener()
    instance = ChatCompletionsBackend(base_url="http://localhost/v1", model="test",
        provider_id="fake", api_key_file=str(key), timeout=5, opener=opener,
        input_cost_per_million=input_price, output_cost_per_million=output_price)
    return instance, opener


def answer(tool_calls=None, usage="missing"):
    msg = {"role": "assistant", "tool_calls": tool_calls} if tool_calls else {
        "role": "assistant", "content": '{"verdict":"approve","findings":[]}'}
    result = {"choices": [{"message": msg, "finish_reason": "tool_calls" if tool_calls else "stop"}]}
    if usage != "missing": result["usage"] = usage
    return result


def test_large_prompt_rejected_before_http_dispatch(tmp_path):
    b, opener = backend(tmp_path, [answer()])
    with pytest.raises(PermissionError, match="token budget"):
        b.review(request({"blob": "x" * 20_000}, {"max_tokens": 10_000}), Inspector())
    assert opener.calls == 0


def test_missing_usage_tool_rounds_keep_reservations_and_eventually_deny(tmp_path):
    call = [{"id": "c", "type": "function", "function": {"name": "list", "arguments": '{"path":"."}'}}]
    b, opener = backend(tmp_path, [answer(call), answer(call), answer(call), answer(call), answer()])
    with pytest.raises(PermissionError, match="token budget"):
        b.review(request(limits={"max_requests": 8, "max_tokens": 36_000}), Inspector())
    assert opener.calls >= 2
    assert b.request_count == opener.calls
    assert b.estimated_tokens is not None and b.estimated_tokens > 0


def test_cost_reservation_and_missing_pricing_fail_closed(tmp_path):
    b, opener = backend(tmp_path, [answer()], input_price=1_000_000, output_price=1_000_000)
    with pytest.raises(PermissionError, match="cost budget"):
        b.review(request(limits={"max_cost_usd": 0.01}), Inspector())
    assert opener.calls == 0
    b, opener = backend(tmp_path, [answer()])
    with pytest.raises(PermissionError, match="without pricing"):
        b.review(request(limits={"max_cost_usd": 1}), Inspector())
    assert opener.calls == 0


def test_valid_usage_completes_with_signed_measured_report(tmp_path):
    usage = {"total_tokens": 10, "prompt_tokens": 7, "completion_tokens": 3, "cost_usd": 0.0002}
    call = [{"id": "c", "type": "function", "function": {"name": "list", "arguments": '{"path":"."}'}}]
    b, opener = backend(tmp_path, [answer(call, usage), answer(usage=usage)], input_price=10, output_price=20)
    key = Ed25519PrivateKey.generate()
    service = MilestoneReviewService(identity=ReviewerProviderIdentity("k", "reviewer", "fake"), private_key=key, backend=b)
    signed = service.review(request(limits={"max_requests": 2, "max_tokens": 40_000, "max_cost_usd": 1}), Inspector())
    report = json.loads(service.last_usage["payload"])
    assert signed.canonical_payload
    assert opener.calls == 2
    assert report["tokens"] == 20 and report["token_measurement"] == "measured"
    assert report["cost_usd"] == 0.0004 and report["cost_measurement"] == "measured"


def test_missing_usage_report_uses_estimate_not_measured(tmp_path):
    call = [{"id": "c", "type": "function", "function": {"name": "list", "arguments": '{"path":"."}'}}]
    b, _ = backend(tmp_path, [answer(call), answer()], input_price=10, output_price=20)
    key = Ed25519PrivateKey.generate()
    service = MilestoneReviewService(identity=ReviewerProviderIdentity("k", "reviewer", "fake"), private_key=key, backend=b)
    service.review(request(limits={"max_requests": 2, "max_tokens": 40_000, "max_cost_usd": 1}), Inspector())
    report = json.loads(service.last_usage["payload"])
    assert report["tokens"] == b.estimated_tokens and report["token_measurement"] == "estimated"
    assert report["cost_usd"] == b.estimated_cost_usd and report["cost_measurement"] == "estimated"
