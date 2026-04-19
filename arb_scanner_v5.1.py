"""
Delta Exchange <-> Bybit Options Arbitrage Scanner v5.1
=======================================================
Scans for cross-exchange price gaps: BUY option on Delta, SELL same contract on Bybit.

Changes from v5:
  [bugfix]   All dollar fields normalized to per-underlying-unit (per ETH, per BTC).
             v5 mixed per-unit and per-lot dollars silently — now consistent.
  [bugfix]   max_fillable_qty replaced with correct lot-matched size logic.
             v5 compared Delta lots vs Bybit lots directly (10x ratio mismatch).
             v5.1 converts both sides to underlying units first, then matches.
  [display]  Qty/$PnL columns replaced by Size/D.Lots/B.Lots/$PnL.
             User sees exactly how many lots to place on each exchange.
  [config]   MIN_ABS_GAP replaced by per-asset MIN_ABS_GAP_PER_UNIT dict.
             {"ETH": 0.50, "BTC": 5.00} — tune based on live data.
  [assert]   Startup assertions confirm BYBIT=10x DELTA lot size ratio.

LOT SIZES (hardcoded, verified against exchange docs):
  DELTA: BTC=0.001, ETH=0.01
  BYBIT: BTC=0.01,  ETH=0.1   (exactly 10x Delta in both assets)

UNIT CONVENTION:
  All $ fields (delta_ask, bybit_bid, raw_gap, net_gap, fee_cost, capital_deployed,
  bybit_im_stress) are per-underlying-unit ($/ETH or $/BTC).
  Exception: expected_pnl_total is per-TRADE (per-unit × fillable underlying).

WARNINGS:
  - This is NOT true arbitrage. It's a cross-exchange spread trade with:
      * settlement time risk (Delta IST vs Bybit UTC timing may differ)
      * index divergence risk (each exchange uses different BTC/ETH index)
      * margin call risk on Bybit short leg if underlying rallies
  - Opportunities shown are ESTIMATES based on top-of-book quotes.
    Actual fills will be worse due to slippage, size constraints, latency.
  - Verify contract specs, settlement times, and IM requirements before live trade.
  - bybit_im_stress is a STRESS-TEST ESTIMATE, not the exchange's official IM.
    Always check your actual Bybit margin requirement before placing a trade.
  - Risk-free rate hardcoded at r=0.05 for all Greeks/BS calculations.
  - Place BOTH D.Lots on Delta AND B.Lots on Bybit to stay delta-hedged.
    Placing mismatched quantities creates unhedged exposure.
"""
from __future__ import annotations

import os
import sys
import math
import time
import hmac
import hashlib
import logging
import datetime
from collections import defaultdict
from dataclasses import dataclass, field
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Optional

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry
from dotenv import load_dotenv

from signal_logger import SignalLogger

# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------
load_dotenv()

API_KEY: str = os.getenv("DELTA_API_KEY", "")
API_SECRET: str = os.getenv("DELTA_API_SECRET", "")
BASE_URL: str = os.getenv("DELTA_BASE_URL", "https://api.india.delta.exchange")
BYBIT_BASE: str = "https://api.bybit.com"

# --- Network ---
DELTA_BATCH_SIZE: int = 10
DELTA_TIMEOUT: int = 5
BYBIT_TIMEOUT: int = 10
MAX_WORKERS: int = 4
MAX_RETRIES: int = 3

# --- Display ---
TOP_PER_EXPIRY_PER_TYPE: int = 1   # top 1 call + top 1 put per expiry

# --- Fee model ---
# Delta option fee per side: min(0.01% notional, 3.5% premium) x 1.18 GST
# Applied TWICE: entry (taker) + settlement (taker). Hence SETTLEMENT_FEE_MULTIPLIER.
DELTA_NOTIONAL_FEE: float = 0.0001
DELTA_PREMIUM_CAP: float = 0.035
GST_RATE: float = 0.18
SETTLEMENT_FEE_MULTIPLIER: float = 2.0   # entry + settlement
BYBIT_TAKER_FEE: float = 0.0             # user confirmed Bybit fees = 0

# --- Holding cost (opportunity cost on capital locked) ---
HOLDING_COST_APR: float = 0.06   # 6% annualized (spot lending / T-bill proxy)

# --- Liquidity filters ---
MIN_OI: float = 0.0
MIN_VOLUME_24H: float = 0.0
MAX_SPREAD_PCT: float = 0.50
MAX_QUOTE_AGE_SEC: int = 60         # tightened from 300s -- arbitrage needs fresh quotes

# --- DTE filters ---
MIN_DTE_DAYS: float = 0.25          # skip < ~6h to expiry (settlement risk)
MAX_DTE_DAYS: float = 45            # skip > 45d (stale, wide spreads)

# --- Quality gates ---
MIN_CAPITAL_RETURN_PCT: float = 0.5
# Per-asset minimum net gap in per-underlying-unit dollars.
# ETH: $0.50/ETH gives real edge after fees. BTC: $5.00/BTC proportionally similar.
# Tune downward (e.g. ETH→0.25) if too few signals; upward for higher quality bar.
MIN_ABS_GAP_PER_UNIT: dict[str, float] = {"ETH": 0.50, "BTC": 5.00}

# BYBIT_MARGIN_RATE removed -- replaced by stress-test in Phase 1.
# Kept as reference for HIGH_MARGIN flag comparison only.
_LEGACY_BYBIT_MARGIN_RATE: float = 0.15

# --- Lot sizes (verified against exchange documentation) ---
# Convention: contract_value = underlying per lot (e.g. 0.01 ETH per Delta lot)
# Bybit is exactly 10x Delta for both assets — asserted at startup.
DELTA_LOT_SIZE: dict[str, float] = {"BTC": 0.001, "ETH": 0.01}
BYBIT_LOT_SIZE: dict[str, float] = {"BTC": 0.01,  "ETH": 0.1}

# --- IV sanity ---
MAX_IV_DIVERGENCE: float = 20.0

# --- Clock drift detection ---
MAX_CLOCK_DRIFT_SEC: int = 10

# --- Greeks ---
BS_RISK_FREE_RATE: float = 0.05    # assumption: r=5% annualized, hardcoded

# --- Stress test grid ---
STRESS_PRICE_SHOCKS = [-0.20, -0.15, -0.10, -0.05, 0.0,
                        0.05,  0.10,  0.15,  0.20]
STRESS_IV_SHOCKS    = [-0.30, 0.0, 0.30]
STRESS_BUFFER       = 1.2          # 20% buffer on worst-case loss
STRESS_FLOOR_PCT    = 0.05         # 5% of notional as minimum IM

# --- Debug mode ---
SCAN_DEBUG: str = os.getenv("SCAN_DEBUG", "0")
DEBUG_MAX_ROWS: int = 200          # cap for SCAN_DEBUG=2 full reject dump

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)-5s | %(message)s",
    datefmt="%H:%M:%S",
)
log = logging.getLogger("arb_scanner")


# ---------------------------------------------------------------------------
# Utility: robust parsing
# ---------------------------------------------------------------------------
def safe_float(value, default: float = 0.0) -> float:
    """Parse a value to float robustly -- handles None, empty strings, strings."""
    if value is None:
        return default
    try:
        f = float(value)
        if math.isnan(f) or math.isinf(f):
            return default
        return f
    except (ValueError, TypeError):
        return default


# ---------------------------------------------------------------------------
# Black-Scholes (self-contained, no scipy)
# Assumption: risk-free rate r = BS_RISK_FREE_RATE = 0.05 (5% p.a.)
# ---------------------------------------------------------------------------
def _norm_cdf(x: float) -> float:
    """Standard normal CDF via math.erf."""
    return 0.5 * (1.0 + math.erf(x / math.sqrt(2.0)))


def _norm_pdf(x: float) -> float:
    """Standard normal PDF."""
    return math.exp(-0.5 * x * x) / math.sqrt(2.0 * math.pi)


def black_scholes_price(
    S: float, K: float, T: float, r: float, sigma: float, opt_type: str
) -> float:
    """
    European option price via Black-Scholes.

    Args:
        S:        Spot price
        K:        Strike price
        T:        Time to expiry in years (floored at 1/365)
        r:        Risk-free rate (annualized decimal, e.g. 0.05)
        sigma:    Implied volatility (annualized decimal, e.g. 0.65)
        opt_type: 'C' for call, 'P' for put

    Returns:
        Option price.  Returns intrinsic value (floored at 0) if inputs degenerate.
    """
    T = max(T, 1.0 / 365.0)
    if sigma <= 0 or S <= 0 or K <= 0:
        if opt_type == "C":
            return max(0.0, S - K * math.exp(-r * T))
        else:
            return max(0.0, K * math.exp(-r * T) - S)

    sqrt_T = math.sqrt(T)
    d1 = (math.log(S / K) + (r + 0.5 * sigma * sigma) * T) / (sigma * sqrt_T)
    d2 = d1 - sigma * sqrt_T

    if opt_type == "C":
        return S * _norm_cdf(d1) - K * math.exp(-r * T) * _norm_cdf(d2)
    else:
        return K * math.exp(-r * T) * _norm_cdf(-d2) - S * _norm_cdf(-d1)


def black_scholes_greeks(
    S: float, K: float, T: float, r: float, sigma: float, opt_type: str
) -> tuple[float, float, float]:
    """
    Compute Delta, Gamma, Vega for a European option.

    Returns:
        (delta, gamma, vega)
        vega is per 1 vol-point move (sigma +0.01 annualized)
    """
    T = max(T, 1.0 / 365.0)
    if sigma <= 0 or S <= 0 or K <= 0:
        return (0.0, 0.0, 0.0)

    sqrt_T = math.sqrt(T)
    d1 = (math.log(S / K) + (r + 0.5 * sigma * sigma) * T) / (sigma * sqrt_T)
    d2 = d1 - sigma * sqrt_T

    pdf_d1 = _norm_pdf(d1)
    gamma = pdf_d1 / (S * sigma * sqrt_T)
    vega_raw = S * pdf_d1 * sqrt_T          # per unit sigma
    vega = vega_raw * 0.01                  # per 1 vol point (0.01 annualized)

    if opt_type == "C":
        delta = _norm_cdf(d1)
    else:
        delta = _norm_cdf(d1) - 1.0

    return (delta, gamma, vega)


# ---------------------------------------------------------------------------
# Bybit index price cache (populated once per scan cycle per asset)
# ---------------------------------------------------------------------------
_index_price_cache: dict[str, float] = {}


def fetch_bybit_index_price(session: requests.Session, asset: str) -> float:
    """
    Fetch current index price from Bybit linear perp ticker.
    Result cached in _index_price_cache for the duration of this scan cycle.
    Endpoint: GET /v5/market/tickers?category=linear&symbol={ASSET}USDT
    Field: indexPrice
    """
    if asset in _index_price_cache:
        return _index_price_cache[asset]

    symbol = f"{asset}USDT"
    url = f"{BYBIT_BASE}/v5/market/tickers"
    params = {"category": "linear", "symbol": symbol}
    try:
        resp = session.get(url, params=params, timeout=BYBIT_TIMEOUT)
        resp.raise_for_status()
        items = resp.json().get("result", {}).get("list", []) or []
        if items:
            price = safe_float(items[0].get("indexPrice"))
            if price > 0:
                _index_price_cache[asset] = price
                log.info("Index price %s: %.2f (from Bybit linear ticker)", asset, price)
                return price
    except requests.RequestException as e:
        log.warning("Failed to fetch Bybit index price for %s: %s", asset, e)

    # Fallback: cache a sentinel so we don't hammer the endpoint
    log.warning("Index price fetch failed for %s -- stress test will use strike as proxy", asset)
    _index_price_cache[asset] = 0.0
    return 0.0


# ---------------------------------------------------------------------------
# Stress-test: honest Bybit IM estimation
# ---------------------------------------------------------------------------
def compute_bybit_im_stress(
    index_price: float,
    strike: float,
    bybit_iv_decimal: float,    # e.g. 0.65 (NOT vol points)
    dte_days: float,
    bybit_bid: float,           # per-underlying-unit ($/ETH or $/BTC)
    contract_value: float,      # Delta lot size in underlying
    opt_type: str,
) -> tuple[float, str]:
    """
    Build 27-scenario P&L grid (9 price shocks × 3 IV shocks).
    Short option on Bybit: we receive bybit_bid premium, pay scenario_price at expiry.

    All inputs and output are per-underlying-unit ($/ETH or $/BTC).
    The contract_value (lot size) is used for the margin floor only.

    Returns:
        (bybit_im_stress_per_unit, peak_im_scenario_pct)
    """
    if index_price <= 0:
        return _legacy_margin_per_unit(strike), "n/a"

    T = max(dte_days / 365.0, 1.0 / 365.0)
    sigma = max(bybit_iv_decimal, 0.01)
    r = BS_RISK_FREE_RATE

    worst_loss = 0.0
    worst_price_shock = "0%"

    for price_shock in STRESS_PRICE_SHOCKS:
        for iv_shock in STRESS_IV_SHOCKS:
            scenario_spot = index_price * (1.0 + price_shock)
            scenario_iv   = sigma * (1.0 + iv_shock)
            scenario_iv   = max(scenario_iv, 0.01)

            # BS price is per-underlying-unit (same units as bybit_bid)
            scenario_option_price = black_scholes_price(
                scenario_spot, strike, T, r, scenario_iv, opt_type
            )
            # Short the option per unit: loss = scenario_price - collected_premium
            loss = scenario_option_price - bybit_bid   # positive = loss
            if loss > worst_loss:
                worst_loss = loss
                worst_price_shock = f"{price_shock:+.0%}"

    # Floor: 5% of spot per unit (not per lot)
    margin_floor = STRESS_FLOOR_PCT * index_price
    bybit_im_stress = max(worst_loss, margin_floor) * STRESS_BUFFER

    return bybit_im_stress, worst_price_shock


def _legacy_margin_per_unit(strike: float) -> float:
    """Fallback flat 15% of strike per underlying unit (when index price unavailable)."""
    return _LEGACY_BYBIT_MARGIN_RATE * strike


# ---------------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------------
@dataclass
class ArbOpportunity:
    bybit_symbol: str
    delta_symbol: str
    opt_type: str                   # 'C' or 'P'
    strike: float
    expiry: datetime.datetime       # UTC datetime (not just date)
    contract_value: float           # Delta lot size in underlying (e.g. 0.01 ETH)
    asset: str                      # 'BTC' or 'ETH' -- needed for lot size lookup

    # All price fields are per-underlying-unit ($/ETH or $/BTC)
    delta_ask: float                # $/underlying-unit (e.g. $/ETH)
    delta_ask_size: float           # in Delta lots
    delta_bid: float                # stored for DB; not used in P&L
    delta_iv: float                 # mark_iv from Delta (vol points, e.g. 65.5)

    bybit_bid: float                # $/underlying-unit
    bybit_bid_size: float           # in Bybit lots
    bybit_ask: float                # stored for DB
    bybit_iv: float                 # markIv from Bybit (vol points)
    bybit_oi: float
    bybit_volume_24h: float
    bybit_spread_pct: float

    # computed at construction
    dte_days: float

    # Phase 1: honest Bybit IM (per-underlying-unit)
    bybit_index_price: float
    bybit_im_stress: float          # $/underlying-unit
    peak_im_scenario_pct: str

    # Phase 2: Greeks
    net_delta: float
    net_gamma: float
    net_vega: float
    flags: list[str] = field(default_factory=list)

    # ------------------------------------------------------------------
    # Lot sizing helpers
    # ------------------------------------------------------------------
    @property
    def delta_lot_size(self) -> float:
        """Underlying per Delta lot (e.g. 0.01 ETH)."""
        return DELTA_LOT_SIZE.get(self.asset, self.contract_value)

    @property
    def bybit_lot_size(self) -> float:
        """Underlying per Bybit lot (e.g. 0.1 ETH = 10x Delta)."""
        return BYBIT_LOT_SIZE.get(self.asset, self.contract_value * 10)

    @property
    def max_fillable_underlying(self) -> float:
        """
        Maximum tradeable underlying (ETH or BTC) matched across both sides.

        Both sides converted to underlying units first, then lot-rounding applied
        so we always place whole lots on both exchanges simultaneously.

        Lot rounding policy (spec §Lot Rounding Policy):
          bybit_lots_possible = floor(bybit_underlying / bybit_lot_size)
          delta_lots_possible = floor(delta_underlying / delta_lot_size)
          matched_bybit_lots  = min(bybit_lots_possible, delta_lots_possible // 10)
          → delta_lots = matched_bybit_lots * 10
          → underlying = matched_bybit_lots * bybit_lot_size
        """
        delta_underlying = self.delta_ask_size * self.delta_lot_size
        bybit_underlying = self.bybit_bid_size * self.bybit_lot_size
        bybit_lots_poss = int(bybit_underlying / self.bybit_lot_size)
        delta_lots_poss = int(delta_underlying / self.delta_lot_size)
        matched_bybit = min(bybit_lots_poss, delta_lots_poss // 10)
        return matched_bybit * self.bybit_lot_size

    @property
    def final_delta_lots(self) -> int:
        """Delta lots to place for a matched trade."""
        delta_underlying = self.delta_ask_size * self.delta_lot_size
        bybit_underlying = self.bybit_bid_size * self.bybit_lot_size
        bybit_lots_poss = int(bybit_underlying / self.bybit_lot_size)
        delta_lots_poss = int(delta_underlying / self.delta_lot_size)
        matched_bybit = min(bybit_lots_poss, delta_lots_poss // 10)
        return matched_bybit * 10

    @property
    def final_bybit_lots(self) -> int:
        """Bybit lots to place for a matched trade."""
        delta_underlying = self.delta_ask_size * self.delta_lot_size
        bybit_underlying = self.bybit_bid_size * self.bybit_lot_size
        bybit_lots_poss = int(bybit_underlying / self.bybit_lot_size)
        delta_lots_poss = int(delta_underlying / self.delta_lot_size)
        return min(bybit_lots_poss, delta_lots_poss // 10)

    # ------------------------------------------------------------------
    # Cost/return properties — all per-underlying-unit
    # ------------------------------------------------------------------
    @property
    def notional(self) -> float:
        """Per-Delta-lot notional in $ (used for fee calculation only)."""
        return self.strike * self.delta_lot_size

    @property
    def delta_fee_per_side(self) -> float:
        """
        Delta fee per underlying unit ($/ETH or $/BTC).

        Fee is calculated per lot, then divided back to per-unit:
          fee_per_lot = min(0.01% notional_per_lot, 3.5% premium_per_lot) * 1.18 GST
          fee_per_unit = fee_per_lot / delta_lot_size
        """
        notional_fee_per_lot = DELTA_NOTIONAL_FEE * self.notional
        premium_cap_per_lot  = DELTA_PREMIUM_CAP * self.delta_ask * self.delta_lot_size
        fee_per_lot = min(notional_fee_per_lot, premium_cap_per_lot) * (1 + GST_RATE)
        return fee_per_lot / self.delta_lot_size   # back to $/underlying-unit

    @property
    def delta_fee_total(self) -> float:
        """Entry + settlement fees on Delta side, per underlying unit."""
        return self.delta_fee_per_side * SETTLEMENT_FEE_MULTIPLIER

    @property
    def bybit_fee(self) -> float:
        """Bybit fee per underlying unit (0 for this user)."""
        return self.bybit_bid * BYBIT_TAKER_FEE

    @property
    def raw_gap(self) -> float:
        """Gross spread per underlying unit ($/ETH or $/BTC)."""
        return self.bybit_bid - self.delta_ask

    @property
    def capital_deployed(self) -> float:
        """Capital per underlying unit: Delta premium + stress-tested Bybit IM."""
        return self.delta_ask + self.bybit_im_stress

    @property
    def holding_cost(self) -> float:
        """Opportunity cost on capital locked, per underlying unit."""
        if self.dte_days <= 0:
            return 0.0
        return self.capital_deployed * HOLDING_COST_APR * (self.dte_days / 365.0)

    @property
    def fee_cost(self) -> float:
        """Total costs per underlying unit: fees + holding."""
        return self.delta_fee_total + self.bybit_fee + self.holding_cost

    @property
    def net_gap(self) -> float:
        """Net profit per underlying unit after ALL costs."""
        return self.raw_gap - self.fee_cost

    @property
    def premium_return_pct(self) -> float:
        if self.delta_ask <= 0:
            return 0.0
        return (self.net_gap / self.delta_ask) * 100

    @property
    def capital_return_pct(self) -> float:
        """Return % on capital per unit — ratio, unit-invariant."""
        if self.capital_deployed <= 0:
            return 0.0
        return (self.net_gap / self.capital_deployed) * 100

    @property
    def annualized_return_pct(self) -> float:
        """Capital return annualized by DTE -- comparable across expiries."""
        if self.dte_days <= 0:
            return 0.0
        return self.capital_return_pct * (365.0 / self.dte_days)

    @property
    def iv_divergence(self) -> float:
        """Absolute difference in IV (vol points) between exchanges."""
        if self.delta_iv <= 0 or self.bybit_iv <= 0:
            return 0.0
        return abs(self.delta_iv - self.bybit_iv)

    @property
    def max_fillable_qty(self) -> float:
        """Alias for max_fillable_underlying — kept for DB/logger compatibility."""
        return self.max_fillable_underlying

    @property
    def expected_pnl_at_max_size(self) -> float:
        """Total expected $ profit for this trade (per-unit × fillable underlying)."""
        return self.net_gap * self.max_fillable_underlying

    @property
    def ranking_score(self) -> float:
        """
        Balanced ranking: rewards both % return and absolute $ size.
        Formula: capital_return_pct * log(1 + net_gap_total)
        """
        if self.capital_return_pct <= 0:
            return 0.0
        dollar_term = math.log1p(max(0.0, self.expected_pnl_at_max_size))
        return self.capital_return_pct * dollar_term

    def quality_check(self) -> tuple[bool, str]:
        min_gap = MIN_ABS_GAP_PER_UNIT.get(self.asset, 1.0)
        if self.net_gap <= 0:
            return False, "negative_net"
        if self.net_gap < min_gap:
            return False, "below_abs_floor"
        if self.notional <= 0:
            return False, "no_notional"
        if self.capital_return_pct < MIN_CAPITAL_RETURN_PCT:
            return False, "below_capital_return"
        if self.dte_days < MIN_DTE_DAYS:
            return False, "too_close_to_expiry"
        if self.dte_days > MAX_DTE_DAYS:
            return False, "too_far_from_expiry"
        if self.iv_divergence > MAX_IV_DIVERGENCE:
            return False, "iv_divergence"
        if self.final_bybit_lots <= 0:
            return False, "no_matched_lots"
        return True, "ok"


# ---------------------------------------------------------------------------
# HTTP session with retry/backoff
# ---------------------------------------------------------------------------
def build_session() -> requests.Session:
    session = requests.Session()
    # urllib3 <1.26 uses method_whitelist; >=1.26 uses allowed_methods.
    # Try modern API first, fall back gracefully.
    try:
        retry_strategy = Retry(
            total=MAX_RETRIES,
            backoff_factor=0.5,
            status_forcelist=[429, 500, 502, 503, 504],
            allowed_methods=["GET"],
            respect_retry_after_header=True,
        )
    except TypeError:
        retry_strategy = Retry(
            total=MAX_RETRIES,
            backoff_factor=0.5,
            status_forcelist=[429, 500, 502, 503, 504],
            method_whitelist=["GET"],
        )
    adapter = HTTPAdapter(
        pool_connections=MAX_WORKERS,
        pool_maxsize=MAX_WORKERS + 2,
        max_retries=retry_strategy,
    )
    session.mount("https://", adapter)
    return session


# ---------------------------------------------------------------------------
# Auth + clock drift check
# ---------------------------------------------------------------------------
def _sign(method: str, timestamp: str, path: str, query: str = "", body: str = "") -> str:
    message = f"{method}{timestamp}{path}{query}{body}"
    return hmac.new(API_SECRET.encode(), message.encode(), hashlib.sha256).hexdigest()


def _auth_headers(method: str, path: str, query: str = "") -> dict:
    ts = str(int(time.time()))
    return {
        "api-key": API_KEY,
        "timestamp": ts,
        "signature": _sign(method, ts, path, query),
        "User-Agent": "delta-arb-scanner/5.1",
        "Content-Type": "application/json",
    }


def check_clock_drift(session: requests.Session) -> None:
    """Warn if local clock is drifted vs Delta server -- breaks HMAC signatures."""
    try:
        r = session.get(f"{BASE_URL}/v2/settings", timeout=DELTA_TIMEOUT)
        server_ts_ms = r.headers.get("Date")
        if not server_ts_ms:
            return
        from email.utils import parsedate_to_datetime
        server_time = parsedate_to_datetime(server_ts_ms).timestamp()
        local_time = time.time()
        drift = abs(local_time - server_time)
        if drift > MAX_CLOCK_DRIFT_SEC:
            log.warning(
                "Clock drift %.1fs vs Delta server -- HMAC signatures may fail. Run NTP sync.",
                drift,
            )
        else:
            log.info("Clock drift vs Delta: %.1fs (OK)", drift)
    except Exception as e:
        log.debug("Clock drift check skipped: %s", e)


# ---------------------------------------------------------------------------
# Delta product catalog
# ---------------------------------------------------------------------------
@dataclass
class DeltaProduct:
    symbol: str
    contract_value: float
    strike: float
    expiry: datetime.datetime    # UTC datetime
    opt_type: str
    underlying: str              # e.g. "BTC", "ETH"


def fetch_delta_products(session: requests.Session) -> dict[str, DeltaProduct]:
    url = f"{BASE_URL}/v2/products"
    params = {"contract_types": "call_options,put_options"}
    try:
        resp = session.get(url, params=params, timeout=DELTA_TIMEOUT)
        resp.raise_for_status()
        items = resp.json().get("result", []) or []
    except requests.RequestException as e:
        log.error("Failed to fetch Delta products: %s", e)
        return {}

    catalog: dict[str, DeltaProduct] = {}
    skipped = 0
    for p in items:
        sym = p.get("symbol") or ""
        if not sym:
            skipped += 1
            continue
        try:
            cv = safe_float(p.get("contract_value"))
            strike = safe_float(p.get("strike_price"))
            settlement = p.get("settlement_time") or ""
            expiry_dt = datetime.datetime.fromisoformat(settlement.replace("Z", "+00:00"))
            contract_type = (p.get("contract_type") or "").lower()
            if "call" in contract_type:
                opt_type = "C"
            elif "put" in contract_type:
                opt_type = "P"
            else:
                skipped += 1
                continue
            if cv <= 0 or strike <= 0:
                skipped += 1
                continue

            underlying_obj = p.get("underlying_asset") or {}
            underlying = (underlying_obj.get("symbol") or "").upper()

            catalog[sym] = DeltaProduct(
                symbol=sym,
                contract_value=cv,
                strike=strike,
                expiry=expiry_dt,
                opt_type=opt_type,
                underlying=underlying,
            )
        except (ValueError, TypeError, AttributeError):
            skipped += 1
            continue

    log.info("Loaded %d Delta option products (skipped %d)", len(catalog), skipped)
    return catalog


# ---------------------------------------------------------------------------
# Symbol conversion Bybit -> Delta
# ---------------------------------------------------------------------------
@dataclass
class ParsedBybitSymbol:
    asset: str
    expiry_date: datetime.date     # UTC calendar date implied by symbol
    strike: float
    opt_type: str                  # 'C' or 'P'
    delta_symbol: str              # corresponding Delta format


def parse_bybit_symbol(bybit_sym: str) -> Optional[ParsedBybitSymbol]:
    """
    Bybit: BTC-3JAN25-98000-C-USDT  or  BTC-3JAN25-98000-C
    Delta: C-BTC-98000-030125
    """
    try:
        clean = bybit_sym.split("-USDT")[0]
        parts = clean.split("-")
        if len(parts) != 4:
            return None
        asset, expiry_str, strike_str, opt_type = parts
        opt_type = opt_type.upper()
        if opt_type not in ("C", "P"):
            return None
        date_obj = datetime.datetime.strptime(expiry_str, "%d%b%y").date()
        strike = safe_float(strike_str)
        if strike <= 0:
            return None
        delta_expiry = date_obj.strftime("%d%m%y")
        delta_sym = f"{opt_type}-{asset}-{strike_str}-{delta_expiry}"
        return ParsedBybitSymbol(
            asset=asset.upper(),
            expiry_date=date_obj,
            strike=strike,
            opt_type=opt_type,
            delta_symbol=delta_sym,
        )
    except (ValueError, IndexError):
        return None


# ---------------------------------------------------------------------------
# Bybit fetch
# ---------------------------------------------------------------------------
def fetch_bybit_options(session: requests.Session, asset: str) -> list[dict]:
    url = f"{BYBIT_BASE}/v5/market/tickers"
    params = {"category": "option", "baseCoin": asset}
    try:
        resp = session.get(url, params=params, timeout=BYBIT_TIMEOUT)
        resp.raise_for_status()
        return resp.json().get("result", {}).get("list", []) or []
    except requests.RequestException as e:
        log.error("Bybit fetch failed for %s: %s", asset, e)
        return []


# ---------------------------------------------------------------------------
# Delta ticker batch fetch
# ---------------------------------------------------------------------------
@dataclass
class DeltaQuote:
    ask: float
    ask_size: float
    bid: float                  # for crossed-market check and DB storage
    mark_iv: float


def fetch_delta_tickers_batch(
    session: requests.Session, symbols: list[str]
) -> dict[str, DeltaQuote]:
    if not symbols:
        return {}
    joined = ",".join(symbols)
    path = f"/v2/tickers/{joined}"
    headers = _auth_headers("GET", path)
    try:
        resp = session.get(f"{BASE_URL}{path}", headers=headers, timeout=DELTA_TIMEOUT)
        if resp.status_code != 200:
            log.warning("Delta batch ticker %d: %s", resp.status_code, resp.text[:200])
            return {}
        data = resp.json().get("result")
        if data is None:
            return {}
        if isinstance(data, dict):
            data = [data]
        result = {}
        for ticker in data:
            sym = ticker.get("symbol", "")
            quotes = ticker.get("quotes") or {}
            ask = safe_float(quotes.get("best_ask"))
            ask_size = safe_float(quotes.get("ask_size"))
            bid = safe_float(quotes.get("best_bid"))
            # mark_iv is usually a decimal like 0.65 -- convert to vol points
            mark_iv_raw = safe_float(ticker.get("mark_vol") or quotes.get("mark_iv"))
            mark_iv = mark_iv_raw * 100 if 0 < mark_iv_raw < 5 else mark_iv_raw
            if ask > 0:
                result[sym] = DeltaQuote(
                    ask=ask, ask_size=ask_size, bid=bid, mark_iv=mark_iv
                )
        return result
    except requests.RequestException as e:
        log.warning("Delta batch request failed: %s", e)
        return {}


# ---------------------------------------------------------------------------
# Pre-filter Bybit options
# ---------------------------------------------------------------------------
@dataclass
class BybitCandidate:
    bybit_symbol: str
    parsed: ParsedBybitSymbol
    bid: float
    bid_size: float
    ask: float
    ask_size: float
    oi: float
    volume_24h: float
    spread_pct: float
    mark_iv: float


def prefilter_bybit(raw_options: list[dict]) -> list[BybitCandidate]:
    candidates: list[BybitCandidate] = []
    now_ms = int(time.time() * 1000)
    stats: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))

    for opt in raw_options:
        b_sym = opt.get("symbol", "")
        parsed = parse_bybit_symbol(b_sym)
        sym_type = parsed.opt_type if parsed else "?"
        stats[sym_type]["total"] += 1

        if parsed is None:
            stats[sym_type]["bad_symbol"] += 1
            continue

        b_bid = safe_float(opt.get("bid1Price"))
        b_ask = safe_float(opt.get("ask1Price"))
        b_bid_size = safe_float(opt.get("bid1Size"))
        b_ask_size = safe_float(opt.get("ask1Size"))

        if b_bid <= 0:
            stats[sym_type]["no_bid"] += 1
            continue

        # Crossed/locked market check
        if b_ask > 0 and b_bid >= b_ask:
            stats[sym_type]["crossed"] += 1
            continue

        oi = safe_float(opt.get("openInterest"))
        vol = safe_float(opt.get("volume24h"))
        mark_iv_raw = safe_float(opt.get("markIv"))
        # Bybit returns markIv as decimal (0.65) or vol points -- normalize to vol points
        mark_iv = mark_iv_raw * 100 if 0 < mark_iv_raw < 5 else mark_iv_raw

        if oi < MIN_OI:
            stats[sym_type]["low_oi"] += 1
            continue
        if vol < MIN_VOLUME_24H:
            stats[sym_type]["low_vol"] += 1
            continue

        if b_ask > 0:
            mid = (b_ask + b_bid) / 2
            spread_pct = (b_ask - b_bid) / mid if mid > 0 else 1.0
            if spread_pct > MAX_SPREAD_PCT:
                stats[sym_type]["wide_spread"] += 1
                continue
        else:
            spread_pct = 0.0

        quote_ts = int(safe_float(opt.get("ts") or opt.get("timestamp")))
        if quote_ts > 0 and (now_ms - quote_ts) > MAX_QUOTE_AGE_SEC * 1000:
            stats[sym_type]["stale"] += 1
            continue

        stats[sym_type]["kept"] += 1
        candidates.append(BybitCandidate(
            bybit_symbol=b_sym,
            parsed=parsed,
            bid=b_bid,
            bid_size=b_bid_size,
            ask=b_ask,
            ask_size=b_ask_size,
            oi=oi,
            volume_24h=vol,
            spread_pct=spread_pct,
            mark_iv=mark_iv,
        ))

    for t in ("C", "P"):
        s = stats[t]
        if s["total"] == 0:
            continue
        log.info(
            "  [%s] total=%d  kept=%d  | no_bid=%d  crossed=%d  low_oi=%d  "
            "low_vol=%d  wide_spread=%d  stale=%d  bad_sym=%d",
            t, s["total"], s["kept"],
            s["no_bid"], s["crossed"], s["low_oi"],
            s["low_vol"], s["wide_spread"], s["stale"], s["bad_symbol"],
        )

    return candidates


# ---------------------------------------------------------------------------
# Core scan
# ---------------------------------------------------------------------------
def scan_asset(
    session: requests.Session,
    asset: str,
    delta_catalog: dict[str, DeltaProduct],
    logger: SignalLogger,
) -> list[ArbOpportunity]:
    log.info("Fetching Bybit %s options...", asset)
    raw_options = fetch_bybit_options(session, asset)
    log.info("Bybit returned %d %s options", len(raw_options), asset)

    # Phase 1: fetch index price once for this asset (2 total API calls: BTC + ETH)
    _index_price_cache.pop(asset, None)   # clear stale cache on new scan cycle
    index_price = fetch_bybit_index_price(session, asset)

    candidates = prefilter_bybit(raw_options)
    log.info(
        "After pre-filter: %d tradeable candidates (dropped %d)",
        len(candidates), len(raw_options) - len(candidates),
    )
    if not candidates:
        logger.log_scan(asset, [], {
            "bybit_index_price": index_price,
            "delta_products_count": len(delta_catalog),
            "bybit_options_count": len(raw_options),
            "candidates_after_prefilter": 0,
            "opportunities_kept": 0,
        })
        return []

    delta_symbols = [c.parsed.delta_symbol for c in candidates]
    chunks = [
        delta_symbols[i: i + DELTA_BATCH_SIZE]
        for i in range(0, len(delta_symbols), DELTA_BATCH_SIZE)
    ]

    log.info(
        "Fetching Delta tickers: %d symbols in %d batches",
        len(delta_symbols), len(chunks),
    )

    delta_quotes: dict[str, DeltaQuote] = {}
    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:
        futures = {
            pool.submit(fetch_delta_tickers_batch, session, chunk): chunk
            for chunk in chunks
        }
        for future in as_completed(futures):
            try:
                delta_quotes.update(future.result())
            except Exception as e:
                log.error("Batch fetch error: %s", e)

    log.info("Got Delta asks for %d / %d symbols", len(delta_quotes), len(delta_symbols))

    opportunities: list[ArbOpportunity] = []
    all_with_reason: list[tuple[ArbOpportunity, str]] = []   # for debug mode
    quality_stats: dict[str, int] = defaultdict(int)
    spec_mismatches = 0
    crossed_delta = 0
    now_utc = datetime.datetime.now(datetime.timezone.utc)
    T_year_scale = 1.0 / 365.0

    for cand in candidates:
        dq = delta_quotes.get(cand.parsed.delta_symbol)
        if dq is None or dq.ask <= 0:
            continue

        # Crossed market on Delta side
        if dq.bid > 0 and dq.bid >= dq.ask:
            crossed_delta += 1
            continue

        product = delta_catalog.get(cand.parsed.delta_symbol)
        if product is None:
            quality_stats["no_product"] += 1
            continue

        # Contract spec verification
        if abs(product.strike - cand.parsed.strike) > 0.01:
            spec_mismatches += 1
            continue
        if product.expiry.date() != cand.parsed.expiry_date:
            spec_mismatches += 1
            continue
        if product.opt_type != cand.parsed.opt_type:
            spec_mismatches += 1
            continue

        # DTE from product expiry (UTC)
        dte_seconds = (product.expiry - now_utc).total_seconds()
        dte_days = dte_seconds / 86400.0

        # --- Phase 1: Bybit IM via stress test ---
        # IV in vol points (e.g. 65.0) → convert to decimal for BS
        bybit_iv_dec = cand.mark_iv / 100.0 if cand.mark_iv >= 5.0 else cand.mark_iv
        bybit_iv_dec = max(bybit_iv_dec, 0.01)

        bybit_im_stress, peak_im_pct = compute_bybit_im_stress(
            index_price=index_price,
            strike=product.strike,
            bybit_iv_decimal=bybit_iv_dec,
            dte_days=dte_days,
            bybit_bid=cand.bid,
            contract_value=product.contract_value,
            opt_type=cand.parsed.opt_type,
        )

        # --- Phase 2: Greeks ---
        delta_iv_dec = dq.mark_iv / 100.0 if dq.mark_iv >= 5.0 else dq.mark_iv
        delta_iv_dec = max(delta_iv_dec, 0.01)
        T = max(dte_days * T_year_scale, T_year_scale)
        S = index_price if index_price > 0 else product.strike

        d_delta_d, d_gamma_d, d_vega_d = black_scholes_greeks(
            S, product.strike, T, BS_RISK_FREE_RATE, delta_iv_dec, cand.parsed.opt_type
        )
        d_delta_b, d_gamma_b, d_vega_b = black_scholes_greeks(
            S, product.strike, T, BS_RISK_FREE_RATE, bybit_iv_dec, cand.parsed.opt_type
        )

        # Long Delta leg, Short Bybit leg
        net_delta = d_delta_d - d_delta_b
        net_gamma = d_gamma_d - d_gamma_b
        net_vega  = d_vega_d  - d_vega_b

        # --- Build opportunity ---
        opp = ArbOpportunity(
            bybit_symbol=cand.bybit_symbol,
            delta_symbol=cand.parsed.delta_symbol,
            opt_type=cand.parsed.opt_type,
            strike=product.strike,
            expiry=product.expiry,
            contract_value=product.contract_value,
            asset=asset,
            delta_ask=dq.ask,
            delta_ask_size=dq.ask_size,
            delta_bid=dq.bid,
            delta_iv=dq.mark_iv,
            bybit_bid=cand.bid,
            bybit_bid_size=cand.bid_size,
            bybit_ask=cand.ask,
            bybit_iv=cand.mark_iv,
            bybit_oi=cand.oi,
            bybit_volume_24h=cand.volume_24h,
            bybit_spread_pct=cand.spread_pct,
            dte_days=dte_days,
            bybit_index_price=index_price,
            bybit_im_stress=bybit_im_stress,
            peak_im_scenario_pct=peak_im_pct,
            net_delta=net_delta,
            net_gamma=net_gamma,
            net_vega=net_vega,
        )

        # --- Phase 2: Flags ---
        flags: list[str] = []
        legacy_margin_per_unit = _LEGACY_BYBIT_MARGIN_RATE * opp.strike
        if legacy_margin_per_unit > 0 and bybit_im_stress / legacy_margin_per_unit > 2.0:
            flags.append("HIGH_MARGIN")
        if opp.delta_ask > 0 and abs(net_vega) > 0.05 * opp.delta_ask:
            flags.append("VEGA_RISK")
        if dte_days < 3.0 and abs(net_gamma) > 0:
            flags.append("HIGH_GAMMA")
        opp.flags = flags

        passed, reason = opp.quality_check()
        quality_stats[reason] += 1
        all_with_reason.append((opp, reason))
        if passed:
            opportunities.append(opp)

    if spec_mismatches:
        log.warning("%d contract spec mismatches (strike/expiry/type)", spec_mismatches)
    if crossed_delta:
        log.warning("%d Delta quotes crossed (bid >= ask)", crossed_delta)

    # Quality gate diagnostic
    total = sum(quality_stats.values())
    if total > 0:
        log.info(
            "  Quality gate: kept=%d  |  neg=%d  abs=%d  no_notional=%d  "
            "cap_ret=%d  too_close=%d  too_far=%d  iv_div=%d  no_size=%d  no_prod=%d",
            quality_stats.get("ok", 0),
            quality_stats.get("negative_net", 0),
            quality_stats.get("below_abs_floor", 0),
            quality_stats.get("no_notional", 0),
            quality_stats.get("below_capital_return", 0),
            quality_stats.get("too_close_to_expiry", 0),
            quality_stats.get("too_far_from_expiry", 0),
            quality_stats.get("iv_divergence", 0),
            quality_stats.get("no_fillable_size", 0),
            quality_stats.get("no_product", 0),
        )

    # --- Logging: ALL passing opportunities (full dataset, not just display-top) ---
    scan_meta = {
        "bybit_index_price": index_price,
        "delta_products_count": len(delta_catalog),
        "bybit_options_count": len(raw_options),
        "candidates_after_prefilter": len(candidates),
        "opportunities_kept": len(opportunities),
    }
    logger.log_scan(asset, opportunities, scan_meta)

    # --- Debug mode ---
    if SCAN_DEBUG >= "1":
        _print_debug(asset, all_with_reason)

    return opportunities


# ---------------------------------------------------------------------------
# Rank: top call + top put per expiry, sorted by nearest expiry
# ---------------------------------------------------------------------------
def group_and_rank(
    opportunities: list[ArbOpportunity],
    top_per_type: int,
) -> list[tuple[datetime.date, list[ArbOpportunity]]]:
    """
    Returns [(expiry_date, [top N calls + top N puts]), ...] ascending by expiry.
    Ensures both call and put representation where available.
    """
    by_expiry: dict[datetime.date, list[ArbOpportunity]] = defaultdict(list)
    for opp in opportunities:
        by_expiry[opp.expiry.date()].append(opp)

    result = []
    for expiry_date in sorted(by_expiry.keys()):
        opps = by_expiry[expiry_date]
        calls = sorted([o for o in opps if o.opt_type == "C"],
                       key=lambda x: x.ranking_score, reverse=True)[:top_per_type]
        puts = sorted([o for o in opps if o.opt_type == "P"],
                      key=lambda x: x.ranking_score, reverse=True)[:top_per_type]
        combined = calls + puts
        combined.sort(key=lambda x: x.ranking_score, reverse=True)
        result.append((expiry_date, combined))
    return result


# ---------------------------------------------------------------------------
# Display
# ---------------------------------------------------------------------------
def print_results(
    asset: str,
    grouped: list[tuple[datetime.date, list[ArbOpportunity]]],
):
    if not grouped:
        log.info("No %s opportunities passed quality filters", asset)
        return

    today_utc = datetime.datetime.now(datetime.timezone.utc).date()
    W = 145   # target width for iPad/Termius

    print(f"\n{'=' * W}")
    min_gap = MIN_ABS_GAP_PER_UNIT.get(asset, 1.0)
    title = (
        f" {asset} OPPORTUNITIES  "
        f"(top {TOP_PER_EXPIRY_PER_TYPE}C+{TOP_PER_EXPIRY_PER_TYPE}P/expiry  "
        f"|  cap>={MIN_CAPITAL_RETURN_PCT}%  "
        f"|  net>=${min_gap}/{asset}  |  DTE {MIN_DTE_DAYS}-{MAX_DTE_DAYS}d) "
    )
    print(f"{title:^{W}}")
    print(f"{'=' * W}")
    print(f"  ACTION: BUY on Delta (pay ask)  +  SELL on Bybit (hit bid)")
    print(f"  NOTE: All $ values per underlying unit (per {asset}). $PnL is total for trade.")
    print(f"        Place BOTH D.Lots on Delta AND B.Lots on Bybit to stay hedged.")

    for expiry_date, opps in grouped:
        if not opps:
            continue
        dte = (expiry_date - today_utc).days
        header = (
            f"\n  EXPIRY (UTC): {expiry_date.strftime('%d-%b-%Y')}  ({dte}d)  "
            f"-  {len(opps)} opportunit{'y' if len(opps)==1 else 'ies'}"
        )
        print(header)
        print(f"  {'-' * (W - 2)}")
        print(
            f"  {'Symbol':<26}"
            f" {'T':>2}"
            f" {'D.Ask':>8}"    # per unit
            f" {'B.Bid':>8}"    # per unit
            f" {'Raw':>7}"      # per unit
            f" {'Costs':>6}"    # per unit
            f" {'Net':>7}"      # per unit
            f" {'Cap$':>9}"     # per unit
            f" {'PeakIM':>7}"
            f" {'Cap%':>6}"
            f" {'Ann%':>6}"
            f" {'Vega%':>6}"
            f" {'Size':>8}"     # fillable underlying (e.g. 0.20 ETH)
            f" {'D.Lots':>7}"   # Delta lots to place
            f" {'B.Lots':>7}"   # Bybit lots to place
            f" {'$PnL':>8}"     # total $ for trade
            f"  {'Flags'}"
        )
        for opp in opps:
            legacy_margin_per_unit = _LEGACY_BYBIT_MARGIN_RATE * opp.strike
            peak_im_ratio = (
                opp.bybit_im_stress / legacy_margin_per_unit
                if legacy_margin_per_unit > 0 else 0.0
            )
            vega_pct = (
                (abs(opp.net_vega) / opp.delta_ask) * 100 if opp.delta_ask > 0 else 0.0
            )
            flags_str = ",".join(opp.flags) if opp.flags else "-"
            size_str = f"{opp.max_fillable_underlying:.4f}"
            print(
                f"  {opp.bybit_symbol:<26}"
                f" {opp.opt_type:>2}"
                f" {opp.delta_ask:>8.2f}"
                f" {opp.bybit_bid:>8.2f}"
                f" {opp.raw_gap:>7.2f}"
                f" {opp.fee_cost:>6.2f}"
                f" {opp.net_gap:>7.2f}"
                f" {opp.capital_deployed:>9.2f}"
                f" {peak_im_ratio:>6.1f}x"
                f" {opp.capital_return_pct:>5.2f}%"
                f" {opp.annualized_return_pct:>5.1f}%"
                f" {vega_pct:>5.1f}%"
                f" {size_str:>8}"
                f" {opp.final_delta_lots:>7d}"
                f" {opp.final_bybit_lots:>7d}"
                f" {opp.expected_pnl_at_max_size:>8.2f}"
                f"  {flags_str}"
            )

    print(f"\n  Legend (all $ per {asset} unit except $PnL):")
    print(f"    D.Ask  = price you PAY on Delta (per {asset})")
    print(f"    B.Bid  = price you GET on Bybit (per {asset})")
    print(f"    Net    = profit after all costs per {asset}")
    print(f"    Cap$   = Delta premium + stress-tested Bybit IM per {asset} (27-scenario grid, 1.2x buffer)")
    print(f"    PeakIM = stress IM vs legacy 15%-of-strike estimate (>2x = HIGH_MARGIN flag)")
    print(f"    Vega%  = |net vega| as % of Delta ask (>5% triggers VEGA_RISK flag)")
    print(f"    Size   = max fillable underlying ({asset}) after lot-matching")
    print(f"    D.Lots = Delta lots to place  |  B.Lots = Bybit lots to place (always 1/10 of D.Lots)")
    print(f"    $PnL   = Net × Size (total $ profit for this trade)")
    print(f"    Costs  = Delta fees x2 (entry+settlement incl. GST) + holding @ {HOLDING_COST_APR*100:.0f}% APR")
    print(f"\n  FLAGS: HIGH_MARGIN=IM>2x legacy  VEGA_RISK=vega>5% premium  HIGH_GAMMA=DTE<3d")
    print(f"\n  WARNINGS:")
    print(f"    - Cross-exchange settlement time may differ (Delta IST vs Bybit UTC)")
    print(f"    - Each exchange uses its own index -- basis risk at settlement")
    print(f"    - bybit_im_stress is an ESTIMATE; verify actual Bybit IM before trading")
    print(f"    - Top-of-book sizes only; deeper book may be thinner\n")


# ---------------------------------------------------------------------------
# Debug output (SCAN_DEBUG >= "1")
# ---------------------------------------------------------------------------
def _print_debug(
    asset: str,
    all_with_reason: list[tuple[ArbOpportunity, str]],
) -> None:
    """Print rejected opportunity summary.  SCAN_DEBUG=1: summary + top-10 near-misses.
    SCAN_DEBUG=2: also full reject table (capped at DEBUG_MAX_ROWS)."""

    rejected = [(o, r) for o, r in all_with_reason if r != "ok"]
    if not rejected:
        print(f"\n  [DEBUG {asset}] No rejected opportunities.")
        return

    print(f"\n{'=' * 100}")
    print(f"  === DEBUG: {asset} REJECTED OPPORTUNITIES ===")
    print(f"{'=' * 100}")

    # Summary by reason
    reason_counts: dict[str, int] = defaultdict(int)
    for _, reason in rejected:
        reason_counts[reason] += 1

    print(f"\n  Summary by reason ({len(rejected)} total rejected):")
    for reason, count in sorted(reason_counts.items(), key=lambda x: -x[1]):
        print(f"    {reason:<30}: {count}")

    # Top-10 near-misses in the "below_capital_return" bucket
    near_misses = [
        (o, r) for o, r in rejected if r == "below_capital_return"
    ]
    near_misses.sort(key=lambda x: x[0].capital_return_pct, reverse=True)
    near_misses = near_misses[:10]

    if near_misses:
        print(
            f"\n  Top-10 'below_capital_return' near-misses "
            f"(threshold = {MIN_CAPITAL_RETURN_PCT}%  --  lower threshold to unlock):"
        )
        print(
            f"  {'Symbol':<26}"
            f" {'T':>2}"
            f" {'Cap%':>6}"
            f" {'Net$':>7}"
            f" {'PeakIM':>7}"
            f" {'Vega%':>6}"
            f" {'D.Lots':>7}"
            f" {'B.Lots':>7}"
            f" {'$PnL':>8}"
            f" {'Flags':<20}"
            f" {'Reason'}"
        )
        for opp, reason in near_misses:
            legacy_mu = _LEGACY_BYBIT_MARGIN_RATE * opp.strike
            peak_im_ratio = opp.bybit_im_stress / legacy_mu if legacy_mu > 0 else 0.0
            vega_pct = (abs(opp.net_vega) / opp.delta_ask * 100) if opp.delta_ask > 0 else 0.0
            flags_str = ",".join(opp.flags) if opp.flags else "-"
            print(
                f"  {opp.bybit_symbol:<26}"
                f" {opp.opt_type:>2}"
                f" {opp.capital_return_pct:>5.2f}%"
                f" {opp.net_gap:>7.2f}"
                f" {peak_im_ratio:>6.1f}x"
                f" {vega_pct:>5.1f}%"
                f" {opp.final_delta_lots:>7d}"
                f" {opp.final_bybit_lots:>7d}"
                f" {opp.expected_pnl_at_max_size:>8.2f}"
                f"  {flags_str:<18}"
                f"  {reason}"
            )

    # Full reject table (SCAN_DEBUG == "2")
    if SCAN_DEBUG >= "2":
        print(f"\n  Full rejected table (capped at {DEBUG_MAX_ROWS} rows):")
        print(
            f"  {'Symbol':<26}"
            f" {'T':>2}"
            f" {'Cap%':>6}"
            f" {'Net$':>7}"
            f" {'PeakIM':>7}"
            f" {'Vega%':>6}"
            f" {'D.Lots':>7}"
            f" {'B.Lots':>7}"
            f" {'Flags':<20}"
            f" {'Reason'}"
        )
        for opp, reason in rejected[:DEBUG_MAX_ROWS]:
            legacy_mu = _LEGACY_BYBIT_MARGIN_RATE * opp.strike
            peak_im_ratio = opp.bybit_im_stress / legacy_mu if legacy_mu > 0 else 0.0
            vega_pct = (abs(opp.net_vega) / opp.delta_ask * 100) if opp.delta_ask > 0 else 0.0
            flags_str = ",".join(opp.flags) if opp.flags else "-"
            print(
                f"  {opp.bybit_symbol:<26}"
                f" {opp.opt_type:>2}"
                f" {opp.capital_return_pct:>5.2f}%"
                f" {opp.net_gap:>7.2f}"
                f" {peak_im_ratio:>6.1f}x"
                f" {vega_pct:>5.1f}%"
                f" {opp.final_delta_lots:>7d}"
                f" {opp.final_bybit_lots:>7d}"
                f"  {flags_str:<18}"
                f"  {reason}"
            )
        if len(rejected) > DEBUG_MAX_ROWS:
            print(f"  ... ({len(rejected) - DEBUG_MAX_ROWS} more rows truncated)")

    print(f"{'=' * 100}\n")


# ---------------------------------------------------------------------------
# Verification helpers (called only when run directly as __main__)
# ---------------------------------------------------------------------------
def _verify_bs_spot_check() -> None:
    """BTC=100000, K=100000, T=30/365, r=0.05, sigma=0.6 -> call ~6500-7500"""
    price = black_scholes_price(100000, 100000, 30 / 365, 0.05, 0.60, "C")
    status = "✓" if 6000 <= price <= 8000 else "✗ OUT OF RANGE"
    print(f"  BS spot-check: ATM call = {price:.2f}  [{status}]")


def _verify_stress_test() -> None:
    """Short OTM call 10% above spot, 7 DTE — worst case should be +price_shock."""
    spot = 100000.0
    strike = 110000.0
    iv_dec = 0.60
    dte = 7.0
    bid = 200.0
    cv = 0.001
    print(f"\n  Stress test: short OTM call  spot={spot}  K={strike}  iv={iv_dec}  DTE={dte}")
    print(f"  {'PriceShock':>12}  {'IVShock':>8}  {'ScenPrice':>10}  {'PnL/contract':>14}")
    T = max(dte / 365.0, 1.0 / 365.0)
    for ps in STRESS_PRICE_SHOCKS:
        for ivs in STRESS_IV_SHOCKS:
            s_spot = spot * (1 + ps)
            s_iv = max(iv_dec * (1 + ivs), 0.01)
            s_price = black_scholes_price(s_spot, strike, T, 0.05, s_iv, "C")
            pnl = (bid - s_price) * cv
            print(f"  {ps:>+12.0%}  {ivs:>+8.0%}  {s_price:>10.2f}  {pnl:>14.4f}")
    im, peak = compute_bybit_im_stress(spot, strike, iv_dec, dte, bid, cv, "C")
    print(f"\n  bybit_im_stress = {im:.4f}  peak_scenario = {peak}")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def main():
    if not API_KEY or not API_SECRET:
        log.error("Set DELTA_API_KEY and DELTA_API_SECRET in .env")
        sys.exit(1)

    # --- Startup assertions: lot size ratio must be exactly 10x ---
    assert DELTA_LOT_SIZE["ETH"] > 0, "DELTA_LOT_SIZE ETH must be > 0"
    assert DELTA_LOT_SIZE["BTC"] > 0, "DELTA_LOT_SIZE BTC must be > 0"
    assert BYBIT_LOT_SIZE["ETH"] == DELTA_LOT_SIZE["ETH"] * 10, \
        f"Bybit ETH lot must be 10x Delta: {BYBIT_LOT_SIZE['ETH']} != {DELTA_LOT_SIZE['ETH'] * 10}"
    assert BYBIT_LOT_SIZE["BTC"] == DELTA_LOT_SIZE["BTC"] * 10, \
        f"Bybit BTC lot must be 10x Delta: {BYBIT_LOT_SIZE['BTC']} != {DELTA_LOT_SIZE['BTC'] * 10}"
    log.info(
        "Lot sizes — Delta: %s  Bybit: %s (10x ratio confirmed)",
        DELTA_LOT_SIZE, BYBIT_LOT_SIZE,
    )
    log.info("All $ values per-underlying-unit unless labeled _total")
    log.info("Debug mode: %s", SCAN_DEBUG)

    start = time.monotonic()
    session = build_session()
    logger = SignalLogger()

    check_clock_drift(session)

    delta_catalog = fetch_delta_products(session)
    if not delta_catalog:
        log.error("Could not load Delta product catalog -- aborting")
        sys.exit(1)

    scan_config = ["BTC", "ETH"]

    for asset in scan_config:
        opportunities = scan_asset(session, asset, delta_catalog, logger)
        grouped = group_and_rank(opportunities, TOP_PER_EXPIRY_PER_TYPE)
        print_results(asset, grouped)

    logger.close()
    session.close()
    elapsed = time.monotonic() - start
    log.info("Total scan time: %.1fs", elapsed)


if __name__ == "__main__":
    import sys as _sys
    if len(_sys.argv) > 1 and _sys.argv[1] == "--verify":
        print("\n=== VERIFICATION SUITE ===")
        _verify_bs_spot_check()
        _verify_stress_test()
        print("\n=== END VERIFICATION ===\n")
    else:
        main()
