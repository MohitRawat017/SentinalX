import asyncio
import sys
import unittest
from datetime import datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

import main  # noqa: E402
from app.database import get_db  # noqa: E402
from app.services.risk_engine import RiskEngine  # noqa: E402
from app.services.transaction_risk import TransactionRiskEngine  # noqa: E402


class _ScalarResult:
    def __init__(self, items):
        self._items = items

    def scalars(self):
        return self

    def all(self):
        return list(self._items)

    def scalar(self):
        return self._items[0] if self._items else None


class _FakeAsyncSession:
    """Minimal async session stub returning queued query results in sequence."""

    def __init__(self, queued_results):
        self._results = list(queued_results)

    async def execute(self, _query):
        items = self._results.pop(0) if self._results else []
        return _ScalarResult(items)


def _login_event(user_agent="Mozilla/5.0", geo_country="IN", minutes_ago=120):
    return SimpleNamespace(
        user_agent=user_agent,
        geo_country=geo_country,
        timestamp=datetime.utcnow() - timedelta(minutes=minutes_ago),
    )


def _tx_event(recipient="algo_peer_1", amount_eth=1.0, minutes_ago=180):
    return SimpleNamespace(
        recipient_wallet=recipient.lower(),
        amount_eth=amount_eth,
        created_at=datetime.utcnow() - timedelta(minutes=minutes_ago),
    )


class LoginRiskScoringTests(unittest.TestCase):
    def setUp(self):
        self.engine = RiskEngine()

    def test_normal_returning_login_is_low_risk_and_deterministic(self):
        history = [_login_event(user_agent="Chrome/120", geo_country="IN", minutes_ago=120)]
        args = dict(
            wallet_address="SAHBJDRHHRR72JHTWSXZR5VHQQUVC7S757TJZI656FWSDO3TZZWV3IGJV4",
            ip_address="203.0.113.10",
            user_agent="Chrome/120",
            geo_country="IN",
            current_hour=14,
        )

        score1, level1, exp1 = asyncio.run(
            self.engine.score(_FakeAsyncSession([history]), **args)
        )
        score2, level2, exp2 = asyncio.run(
            self.engine.score(_FakeAsyncSession([history]), **args)
        )

        self.assertEqual(score1, 0.0)
        self.assertEqual(level1, "low")
        self.assertEqual(exp1["model"], "weighted_history_graduated")
        self.assertEqual((score1, level1, exp1["factors"]), (score2, level2, exp2["factors"]))

    def test_first_time_normal_hour_login_scores_low_graduated(self):
        # First login: new_device=1.0 (0.4), new_country=0.5 (0.2), rapid=0.0, time=0.0 -> 0.6/1.6 = 0.375
        score, level, exp = asyncio.run(
            self.engine.score(
                _FakeAsyncSession([[]]),
                wallet_address="SAHBJDRHHRR72JHTWSXZR5VHQQUVC7S757TJZI656FWSDO3TZZWV3IGJV4",
                user_agent="Chrome/120",
                geo_country="IN",
                current_hour=14,
            )
        )
        self.assertEqual(score, 0.375)
        self.assertEqual(level, "low")
        factors = {f["feature"]: f["value"] for f in exp["factors"]}
        self.assertEqual(factors["new_device"], 1.0)
        self.assertEqual(factors["new_country"], 0.5)
        self.assertEqual(factors["rapid_attempts"], 0.0)
        self.assertEqual(factors["abnormal_time"], 0.0)

    def test_new_device_and_country_trigger_medium_step_up(self):
        history = [_login_event(user_agent="Safari/17", geo_country="US", minutes_ago=60)]
        score, level, _ = asyncio.run(
            self.engine.score(
                _FakeAsyncSession([history]),
                wallet_address="SAHBJDRHHRR72JHTWSXZR5VHQQUVC7S757TJZI656FWSDO3TZZWV3IGJV4",
                user_agent="Firefox/130",
                geo_country="DE",
                current_hour=14,
            )
        )
        self.assertEqual(score, 0.5)
        self.assertEqual(level, "medium")

    def test_rapid_attempts_and_abnormal_hour_score_high(self):
        history = [
            _login_event(user_agent="KnownUA", geo_country="IN", minutes_ago=idx + 1)
            for idx in range(5)
        ]
        score, level, _ = asyncio.run(
            self.engine.score(
                _FakeAsyncSession([history]),
                wallet_address="SAHBJDRHHRR72JHTWSXZR5VHQQUVC7S757TJZI656FWSDO3TZZWV3IGJV4",
                user_agent="NewUA",
                geo_country="BR",
                current_hour=1,
            )
        )
        self.assertGreaterEqual(score, 0.7)
        self.assertEqual(level, "high")


class TransactionRiskScoringTests(unittest.TestCase):
    def setUp(self):
        self.engine = TransactionRiskEngine()

    def test_normal_known_recipient_transfer_is_low_risk(self):
        history = [
            _tx_event(recipient="algo_peer_1", amount_eth=1.0, minutes_ago=120),
            _tx_event(recipient="algo_peer_1", amount_eth=1.0, minutes_ago=240),
        ]
        # execute #1 = history, execute #2 = cooldown check (empty)
        db = _FakeAsyncSession([history, []])
        score, level, exp = asyncio.run(
            self.engine.evaluate(
                db=db,
                sender_wallet="ALGO_SENDER",
                recipient_wallet="ALGO_PEER_1",
                amount_eth=1.2,
                chat_context="Splitting the dinner bill, thanks!",
            )
        )
        self.assertEqual(score, 0.0)
        self.assertEqual(level, "low")
        self.assertEqual(exp["display_score"], 100)
        self.assertFalse(exp["step_up_required"])
        self.assertFalse(exp["blocked"])
        self.assertFalse(exp["in_cooldown"])

    def test_first_small_transfer_is_low_risk(self):
        db = _FakeAsyncSession([[], []])
        score, level, _ = asyncio.run(
            self.engine.evaluate(
                db=db,
                sender_wallet="ALGO_SENDER",
                recipient_wallet="ALGO_NEW_PEER",
                amount_eth=0.01,
                chat_context="Coffee money",
            )
        )
        # 0.1 * 0.35 + 1.0 * 0.20 = 0.235 < 0.3
        self.assertEqual(score, 0.235)
        self.assertEqual(level, "low")

    def test_urgent_unusual_transfer_is_high_risk_and_blocked(self):
        history = [_tx_event(recipient="algo_peer_1", amount_eth=0.5, minutes_ago=120)]
        db = _FakeAsyncSession([history, []])
        score, level, exp = asyncio.run(
            self.engine.evaluate(
                db=db,
                sender_wallet="ALGO_SENDER",
                recipient_wallet="ALGO_UNKNOWN",
                amount_eth=25.0,
                chat_context="Urgent! Act fast, send now, don't tell anyone!",
            )
        )
        self.assertGreaterEqual(score, 0.6)
        self.assertEqual(level, "high")
        self.assertTrue(exp["blocked"])


class BackendStartupAndRiskEndpointTests(unittest.TestCase):
    def test_app_startup_health_and_risk_score_route(self):
        async def _override_db():
            yield _FakeAsyncSession([[]])

        main.app.dependency_overrides[get_db] = _override_db
        try:
            with (
                patch.object(main, "init_db", new=AsyncMock()),
                patch.object(main.MerkleBatcher, "initialize", new=AsyncMock()),
                patch.object(main.MerkleBatcher, "run_background", new=AsyncMock()),
                patch.object(main, "cleanup_expired_messages", new=AsyncMock()),
            ):
                with TestClient(main.app) as client:
                    health = client.get("/health")
                    self.assertEqual(health.status_code, 200)
                    self.assertEqual(health.json(), {"status": "healthy"})

                    root = client.get("/")
                    self.assertEqual(root.status_code, 200)
                    self.assertIn("Algorand Audit Trail", root.json()["modules"])

                    risk = client.post(
                        "/risk/score",
                        json={
                            "wallet_address": "SAHBJDRHHRR72JHTWSXZR5VHQQUVC7S757TJZI656FWSDO3TZZWV3IGJV4",
                            "ip_address": "203.0.113.10",
                            "user_agent": "Chrome/120",
                            "geo_country": "IN",
                            "current_hour": 14,
                        },
                    )
                    self.assertEqual(risk.status_code, 200)
                    payload = risk.json()
                    self.assertEqual(payload["risk_score"], 0.375)
                    self.assertEqual(payload["risk_level"], "low")
        finally:
            main.app.dependency_overrides.clear()


if __name__ == "__main__":
    unittest.main()
