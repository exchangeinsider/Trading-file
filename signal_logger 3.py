"""
signal_logger.py — SQLite signal logging for arb_scanner_v5
============================================================
Logs every quality-passing arbitrage opportunity to a persistent SQLite DB.

Usage:
    from signal_logger import SignalLogger
    logger = SignalLogger()          # uses LOG_DB_PATH env var or default path
    logger.log_scan(asset, opportunities, scan_meta)
    logger.close()

DB path precedence:
    1. LOG_DB_PATH environment variable (for Docker: /data/signals.db)
    2. /home/ubuntu/my-trading-framework/signals.db (production default)

scan_meta expected keys:
    bybit_index_price, delta_products_count, bybit_options_count,
    candidates_after_prefilter, opportunities_kept
"""
from __future__ import annotations

import os
import json
import logging
import sqlite3
import datetime
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from arb_scanner_v5 import ArbOpportunity

log = logging.getLogger("arb_scanner.logger")

_DEFAULT_DB_PATH = "/home/ubuntu/my-trading-framework/signals.db"
SCANNER_VERSION = "v5.0"

# ---------------------------------------------------------------------------
# Schema DDL
# ---------------------------------------------------------------------------
_DDL_SCANS = """
CREATE TABLE IF NOT EXISTS scans (
    scan_id              INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp_utc        TEXT    NOT NULL,
    asset                TEXT    NOT NULL,
    scanner_version      TEXT    NOT NULL,
    bybit_index_price    REAL,
    delta_products_count INTEGER,
    bybit_options_count  INTEGER,
    candidates_after_prefilter INTEGER,
    opportunities_kept   INTEGER
);
"""

_DDL_SIGNALS = """
CREATE TABLE IF NOT EXISTS signals (
    signal_id            INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id              INTEGER NOT NULL REFERENCES scans(scan_id),
    timestamp_utc        TEXT    NOT NULL,
    -- Contract
    bybit_symbol         TEXT    NOT NULL,
    delta_symbol         TEXT    NOT NULL,
    opt_type             TEXT    NOT NULL,
    strike               REAL    NOT NULL,
    expiry_utc           TEXT    NOT NULL,
    dte_days             REAL    NOT NULL,
    contract_value       REAL,
    -- Quotes
    delta_ask            REAL,
    delta_ask_size       REAL,
    delta_bid            REAL,
    delta_iv             REAL,
    bybit_bid            REAL,
    bybit_bid_size       REAL,
    bybit_ask            REAL,
    bybit_iv             REAL,
    bybit_oi             REAL,
    bybit_volume_24h     REAL,
    bybit_spread_pct     REAL,
    bybit_index_price    REAL,
    -- Economics
    raw_gap              REAL,
    fee_cost             REAL,
    holding_cost         REAL,
    net_gap              REAL,
    capital_deployed     REAL,
    bybit_im_stress      REAL,
    peak_im_scenario_pct TEXT,
    capital_return_pct   REAL,
    annualized_return_pct REAL,
    iv_divergence        REAL,
    max_fillable_qty     REAL,
    expected_pnl_at_max_size REAL,
    ranking_score        REAL,
    -- Greeks
    net_delta            REAL,
    net_gamma            REAL,
    net_vega             REAL,
    -- Flags
    flags                TEXT,
    -- Reserved: Phase 3 settlement reconciliation
    delta_settle_price   REAL    DEFAULT NULL,
    bybit_settle_price   REAL    DEFAULT NULL,
    realized_basis       REAL    DEFAULT NULL,
    reconciled_at_utc    TEXT    DEFAULT NULL
);
"""

_DDL_INDEXES = [
    "CREATE INDEX IF NOT EXISTS idx_signals_expiry  ON signals(expiry_utc);",
    "CREATE INDEX IF NOT EXISTS idx_signals_symbol  ON signals(bybit_symbol);",
    "CREATE INDEX IF NOT EXISTS idx_scans_timestamp ON scans(timestamp_utc);",
]


# ---------------------------------------------------------------------------
# SignalLogger
# ---------------------------------------------------------------------------
class SignalLogger:
    """Opens one SQLite connection per scan cycle; logs passing signals in bulk."""

    def __init__(self, db_path: str = "") -> None:
        if not db_path:
            db_path = os.getenv("LOG_DB_PATH", _DEFAULT_DB_PATH)
        self.db_path = db_path
        self._ensure_dir()
        self._conn: sqlite3.Connection | None = None
        self._init_schema()

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------
    def log_scan(
        self,
        asset: str,
        opportunities: list[ArbOpportunity],
        scan_meta: dict,
    ) -> None:
        """
        Insert one scans row + N signals rows for this scan cycle.
        Uses a single connection open/close per call; executemany for bulk insert.
        Swallows DB errors — scanner must not crash on logging failure.
        """
        try:
            conn = self._open()
            ts = datetime.datetime.now(datetime.timezone.utc).isoformat()

            # Insert scan row
            cur = conn.execute(
                """
                INSERT INTO scans
                    (timestamp_utc, asset, scanner_version,
                     bybit_index_price, delta_products_count, bybit_options_count,
                     candidates_after_prefilter, opportunities_kept)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ts,
                    asset,
                    SCANNER_VERSION,
                    scan_meta.get("bybit_index_price"),
                    scan_meta.get("delta_products_count"),
                    scan_meta.get("bybit_options_count"),
                    scan_meta.get("candidates_after_prefilter"),
                    scan_meta.get("opportunities_kept"),
                ),
            )
            scan_id = cur.lastrowid

            if opportunities:
                rows = [_opp_to_row(opp, scan_id, ts) for opp in opportunities]
                conn.executemany(
                    """
                    INSERT INTO signals
                        (scan_id, timestamp_utc,
                         bybit_symbol, delta_symbol, opt_type, strike, expiry_utc,
                         dte_days, contract_value,
                         delta_ask, delta_ask_size, delta_bid, delta_iv,
                         bybit_bid, bybit_bid_size, bybit_ask, bybit_iv,
                         bybit_oi, bybit_volume_24h, bybit_spread_pct, bybit_index_price,
                         raw_gap, fee_cost, holding_cost, net_gap,
                         capital_deployed, bybit_im_stress, peak_im_scenario_pct,
                         capital_return_pct, annualized_return_pct, iv_divergence,
                         max_fillable_qty, expected_pnl_at_max_size, ranking_score,
                         net_delta, net_gamma, net_vega,
                         flags)
                    VALUES
                        (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                    """,
                    rows,
                )

            conn.commit()
            log.info(
                "DB: logged scan_id=%d  asset=%s  signals=%d",
                scan_id, asset, len(opportunities),
            )
        except Exception as exc:
            log.warning("DB write failed (scanner continues): %s", exc)
        finally:
            self._close()

    def close(self) -> None:
        """Explicit close — call at program exit."""
        self._close()

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------
    def _ensure_dir(self) -> None:
        d = os.path.dirname(self.db_path)
        if d:
            os.makedirs(d, exist_ok=True)

    def _init_schema(self) -> None:
        try:
            conn = self._open()
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute(_DDL_SCANS)
            conn.execute(_DDL_SIGNALS)
            for idx_sql in _DDL_INDEXES:
                conn.execute(idx_sql)
            conn.commit()
            log.info("DB schema ready: %s", self.db_path)
        except Exception as exc:
            log.warning("DB schema init failed: %s", exc)
        finally:
            self._close()

    def _open(self) -> sqlite3.Connection:
        if self._conn is None:
            self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
            self._conn.execute("PRAGMA journal_mode=WAL;")
        return self._conn

    def _close(self) -> None:
        if self._conn is not None:
            try:
                self._conn.close()
            except Exception:
                pass
            self._conn = None


# ---------------------------------------------------------------------------
# Row builder
# ---------------------------------------------------------------------------
def _opp_to_row(opp: ArbOpportunity, scan_id: int, ts: str) -> tuple:
    """Convert ArbOpportunity to a flat tuple matching signals INSERT order."""
    flags_str = json.dumps(opp.flags) if opp.flags else "[]"
    # delta_bid: ArbOpportunity stores it (added in v5 dataclass); fall back gracefully
    delta_bid = getattr(opp, "delta_bid", 0.0)
    bybit_ask = getattr(opp, "bybit_ask", 0.0)

    return (
        scan_id,
        ts,
        opp.bybit_symbol,
        opp.delta_symbol,
        opp.opt_type,
        opp.strike,
        opp.expiry.isoformat(),
        opp.dte_days,
        opp.contract_value,
        opp.delta_ask,
        opp.delta_ask_size,
        delta_bid,
        opp.delta_iv,
        opp.bybit_bid,
        opp.bybit_bid_size,
        bybit_ask,
        opp.bybit_iv,
        opp.bybit_oi,
        opp.bybit_volume_24h,
        opp.bybit_spread_pct,
        opp.bybit_index_price,
        opp.raw_gap,
        opp.fee_cost,
        opp.holding_cost,
        opp.net_gap,
        opp.capital_deployed,
        opp.bybit_im_stress,
        opp.peak_im_scenario_pct,
        opp.capital_return_pct,
        opp.annualized_return_pct,
        opp.iv_divergence,
        opp.max_fillable_qty,
        opp.expected_pnl_at_max_size,
        opp.ranking_score,
        opp.net_delta,
        opp.net_gamma,
        opp.net_vega,
        flags_str,
    )


# ---------------------------------------------------------------------------
# Self-test (run directly: python3 signal_logger.py)
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    import tempfile
    import math as _math

    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")

    @dataclass_like := __import__("dataclasses").dataclass
    class _FakeOpp:
        bybit_symbol: str = "BTC-25APR25-100000-C"
        delta_symbol: str = "C-BTC-100000-250425"
        opt_type: str = "C"
        strike: float = 100000.0
        expiry: datetime.datetime = None
        contract_value: float = 0.001
        delta_ask: float = 120.0
        delta_ask_size: float = 5.0
        delta_bid: float = 115.0
        delta_iv: float = 65.0
        bybit_bid: float = 145.0
        bybit_bid_size: float = 3.0
        bybit_ask: float = 148.0
        bybit_iv: float = 62.0
        bybit_oi: float = 100.0
        bybit_volume_24h: float = 20.0
        bybit_spread_pct: float = 0.02
        bybit_index_price: float = 100000.0
        dte_days: float = 7.0
        bybit_im_stress: float = 320.0
        peak_im_scenario_pct: str = "+15%"
        net_delta: float = 0.001
        net_gamma: float = 0.0
        net_vega: float = 0.03
        flags: list = None

        @property
        def notional(self):
            return self.strike * self.contract_value

        @property
        def raw_gap(self):
            return self.bybit_bid - self.delta_ask

        @property
        def delta_fee_total(self):
            return 0.5

        @property
        def bybit_fee(self):
            return 0.0

        @property
        def holding_cost(self):
            return 0.14

        @property
        def fee_cost(self):
            return self.delta_fee_total + self.bybit_fee + self.holding_cost

        @property
        def net_gap(self):
            return self.raw_gap - self.fee_cost

        @property
        def capital_deployed(self):
            return self.delta_ask + self.bybit_im_stress

        @property
        def capital_return_pct(self):
            return (self.net_gap / self.capital_deployed) * 100

        @property
        def annualized_return_pct(self):
            return self.capital_return_pct * (365.0 / self.dte_days)

        @property
        def iv_divergence(self):
            return abs(self.delta_iv - self.bybit_iv)

        @property
        def max_fillable_qty(self):
            return min(self.delta_ask_size, self.bybit_bid_size)

        @property
        def expected_pnl_at_max_size(self):
            return self.net_gap * self.max_fillable_qty

        @property
        def ranking_score(self):
            return self.capital_return_pct * _math.log1p(max(0, self.expected_pnl_at_max_size))

    _now = datetime.datetime.now(datetime.timezone.utc)

    opps = []
    for i in range(2):
        o = _FakeOpp()
        o.expiry = _now + datetime.timedelta(days=7)
        o.flags = ["HIGH_MARGIN"] if i == 0 else []
        o.bybit_symbol = f"BTC-25APR25-{100000 + i*1000}-C"
        opps.append(o)

    with tempfile.TemporaryDirectory() as tmp:
        db_path = os.path.join(tmp, "test_signals.db")
        logger = SignalLogger(db_path=db_path)

        meta = {
            "bybit_index_price": 100000.0,
            "delta_products_count": 500,
            "bybit_options_count": 200,
            "candidates_after_prefilter": 50,
            "opportunities_kept": 2,
        }
        logger.log_scan("BTC", opps, meta)

        # Read back and verify
        conn = sqlite3.connect(db_path)
        rows = conn.execute("SELECT * FROM signals").fetchall()
        scans = conn.execute("SELECT * FROM scans").fetchall()
        conn.close()

        assert len(scans) == 1, f"Expected 1 scan, got {len(scans)}"
        assert len(rows) == 2, f"Expected 2 signals, got {len(rows)}"
        print(f"\n✓ LOGGER SELF-TEST PASSED")
        print(f"  scans rows  : {len(scans)}")
        print(f"  signals rows: {len(rows)}")
        print(f"  flags col   : {rows[0][-5]}")   # flags column
        print(f"  scan asset  : {scans[0][2]}")
