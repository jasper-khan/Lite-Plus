use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Datelike, Duration as ChronoDuration, FixedOffset, NaiveDate, TimeZone, Utc};
use rusqlite::{params, Connection, OptionalExtension, Row, Transaction};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::database::dbcore::{format_db_time, parse_db_time, parse_db_time_opt, DbCore};
use crate::database::models::Client;
use crate::utils::{expiry, trafficreset};

pub const MICROS_PER_UNIT: i64 = 1_000_000;
pub const DEFAULT_FX_ENDPOINT: &str = "https://api.frankfurter.app/latest?from=USD";
pub const FX_PROVIDER: &str = "frankfurter";
const MAX_FX_BODY_BYTES: usize = 1 << 20;

pub const REQUIRED_FX_CURRENCIES: &[&str] = &["USD", "CNY", "EUR", "GBP", "CAD", "HKD"];

pub const PRICE_SOURCE_MIGRATION: &str = "migration";
pub const PRICE_SOURCE_CLIENT_EDIT: &str = "client_edit";
pub const PRICE_SOURCE_RENEWAL: &str = "renewal";

pub const ENTRY_TYPE_BASE_ACCRUAL: &str = "base_accrual";
pub const ENTRY_TYPE_TRAFFIC_RESET: &str = "traffic_reset";
pub const ENTRY_TYPE_IP_CHANGE: &str = "ip_change";
pub const ENTRY_TYPE_ONE_TIME: &str = "one_time";
pub const ENTRY_TYPE_ADJUSTMENT: &str = "adjustment";
pub const ENTRY_TYPE_REVERSAL: &str = "reversal";

/// Sorted list of ISO-4217 currency codes accepted by Go's `golang.org/x/text/currency.ParseISO`.
const ISO_4217_CODES: &[&str] = &[
    "ADP", "AED", "AFA", "AFN", "ALK", "ALL", "AMD", "ANG", "AOA", "AOK", "AON", "AOR", "ARA",
    "ARL", "ARM", "ARP", "ARS", "ATS", "AUD", "AWG", "AZM", "AZN", "BAD", "BAM", "BAN", "BBD",
    "BDT", "BEC", "BEF", "BEL", "BGL", "BGM", "BGN", "BGO", "BHD", "BIF", "BMD", "BND", "BOB",
    "BOL", "BOP", "BOV", "BRB", "BRC", "BRE", "BRL", "BRN", "BRR", "BRZ", "BSD", "BTN", "BUK",
    "BWP", "BYB", "BYN", "BYR", "BZD", "CAD", "CDF", "CHE", "CHF", "CHW", "CLE", "CLF", "CLP",
    "CNH", "CNX", "CNY", "COP", "COU", "CRC", "CSD", "CSK", "CUC", "CUP", "CVE", "CYP", "CZK",
    "DDM", "DEM", "DJF", "DKK", "DOP", "DZD", "ECS", "ECV", "EEK", "EGP", "ERN", "ESA", "ESB",
    "ESP", "ETB", "EUR", "FIM", "FJD", "FKP", "FRF", "GBP", "GEK", "GEL", "GHC", "GHS", "GIP",
    "GMD", "GNF", "GNS", "GQE", "GRD", "GTQ", "GWE", "GWP", "GYD", "HKD", "HNL", "HRD", "HRK",
    "HTG", "HUF", "IDR", "IEP", "ILP", "ILR", "ILS", "INR", "IQD", "IRR", "ISJ", "ISK", "ITL",
    "JMD", "JOD", "JPY", "KES", "KGS", "KHR", "KMF", "KPW", "KRH", "KRO", "KRW", "KWD", "KYD",
    "KZT", "LAK", "LBP", "LKR", "LRD", "LSL", "LTL", "LTT", "LUC", "LUF", "LUL", "LVL", "LVR",
    "LYD", "MAD", "MAF", "MCF", "MDC", "MDL", "MGA", "MGF", "MKD", "MKN", "MLF", "MMK", "MNT",
    "MOP", "MRO", "MRU", "MTL", "MTP", "MUR", "MVP", "MVR", "MWK", "MXN", "MXP", "MXV", "MYR",
    "MZE", "MZM", "MZN", "NAD", "NGN", "NIC", "NIO", "NLG", "NOK", "NPR", "NZD", "OMR", "PAB",
    "PEI", "PEN", "PES", "PGK", "PHP", "PKR", "PLN", "PLZ", "PTE", "PYG", "QAR", "RHD", "ROL",
    "RON", "RSD", "RUB", "RUR", "RWF", "SAR", "SBD", "SCR", "SDD", "SDG", "SDP", "SEK", "SGD",
    "SHP", "SIT", "SKK", "SLE", "SLL", "SOS", "SRD", "SRG", "SSP", "STD", "STN", "SUR", "SVC",
    "SYP", "SZL", "THB", "TJR", "TJS", "TMM", "TMT", "TND", "TOP", "TPE", "TRL", "TRY", "TTD",
    "TWD", "TZS", "UAH", "UAK", "UGS", "UGX", "USD", "USN", "USS", "UYI", "UYP", "UYU", "UYW",
    "UZS", "VEB", "VED", "VEF", "VES", "VND", "VNN", "VUV", "WST", "XAF", "XAG", "XAU", "XBA",
    "XBB", "XBC", "XBD", "XCD", "XDR", "XEU", "XFO", "XFU", "XOF", "XPD", "XPF", "XPT", "XRE",
    "XSU", "XTS", "XUA", "XXX", "YDD", "YER", "YUD", "YUM", "YUN", "YUR", "ZAL", "ZAR", "ZMK",
    "ZMW", "ZRN", "ZRZ", "ZWD", "ZWG", "ZWL", "ZWR",
];

#[derive(Debug, Clone)]
pub enum BillingError {
    InvalidInput(String),
    NotFound(String),
    Internal(String),
}

impl std::fmt::Display for BillingError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidInput(msg) => write!(f, "invalid billing input: {msg}"),
            Self::NotFound(msg) => write!(f, "{msg}"),
            Self::Internal(msg) => write!(f, "{msg}"),
        }
    }
}

impl std::error::Error for BillingError {}

impl From<String> for BillingError {
    fn from(s: String) -> Self {
        Self::Internal(s)
    }
}

impl From<rusqlite::Error> for BillingError {
    fn from(e: rusqlite::Error) -> Self {
        match e {
            rusqlite::Error::QueryReturnedNoRows => Self::NotFound("record not found".to_string()),
            other => Self::Internal(other.to_string()),
        }
    }
}

fn invalid_input(msg: impl Into<String>) -> BillingError {
    BillingError::InvalidInput(msg.into())
}

// ============================================================================
// Exact unsigned big integer (base 2^32) for 1:1 Go math/big.Rat precision
// ============================================================================

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct BigUint {
    /// Little-endian 32-bit limbs, no trailing zeros.
    limbs: Vec<u32>,
}

impl BigUint {
    fn zero() -> Self {
        Self { limbs: Vec::new() }
    }

    fn one() -> Self {
        Self { limbs: vec![1] }
    }

    fn from_u128(mut v: u128) -> Self {
        let mut limbs = Vec::new();
        while v > 0 {
            limbs.push((v & 0xffff_ffff) as u32);
            v >>= 32;
        }
        Self { limbs }
    }

    fn is_zero(&self) -> bool {
        self.limbs.is_empty()
    }

    fn trim(&mut self) {
        while matches!(self.limbs.last(), Some(0)) {
            self.limbs.pop();
        }
    }

    fn bit_len(&self) -> usize {
        match self.limbs.last() {
            None => 0,
            Some(&top) => (self.limbs.len() - 1) * 32 + (32 - top.leading_zeros() as usize),
        }
    }

    fn get_bit(&self, idx: usize) -> bool {
        let limb = idx / 32;
        if limb >= self.limbs.len() {
            return false;
        }
        ((self.limbs[limb] >> (idx % 32)) & 1) != 0
    }

    fn set_bit(&mut self, idx: usize) {
        let limb = idx / 32;
        if limb >= self.limbs.len() {
            self.limbs.resize(limb + 1, 0);
        }
        self.limbs[limb] |= 1u32 << (idx % 32);
    }

    fn cmp_val(&self, other: &Self) -> std::cmp::Ordering {
        if self.limbs.len() != other.limbs.len() {
            return self.limbs.len().cmp(&other.limbs.len());
        }
        for (&a, &b) in self.limbs.iter().rev().zip(other.limbs.iter().rev()) {
            if a != b {
                return a.cmp(&b);
            }
        }
        std::cmp::Ordering::Equal
    }

    fn add_u32(&mut self, mut carry: u64) {
        for limb in &mut self.limbs {
            let sum = (*limb as u64) + carry;
            *limb = sum as u32;
            carry = sum >> 32;
            if carry == 0 {
                break;
            }
        }
        if carry > 0 {
            self.limbs.push(carry as u32);
        }
    }

    fn mul_u32(&mut self, factor: u32) {
        if factor == 0 || self.is_zero() {
            self.limbs.clear();
            return;
        }
        let mut carry = 0u64;
        for limb in &mut self.limbs {
            let prod = (*limb as u64) * (factor as u64) + carry;
            *limb = prod as u32;
            carry = prod >> 32;
        }
        if carry > 0 {
            self.limbs.push(carry as u32);
        }
    }

    fn mul(&self, other: &Self) -> Self {
        if self.is_zero() || other.is_zero() {
            return Self::zero();
        }
        let mut out = vec![0u32; self.limbs.len() + other.limbs.len()];
        for (i, &a) in self.limbs.iter().enumerate() {
            let mut carry = 0u64;
            for (j, &b) in other.limbs.iter().enumerate() {
                let acc = (out[i + j] as u64) + (a as u64) * (b as u64) + carry;
                out[i + j] = acc as u32;
                carry = acc >> 32;
            }
            if carry > 0 {
                out[i + other.limbs.len()] = carry as u32;
            }
        }
        let mut res = Self { limbs: out };
        res.trim();
        res
    }

    fn shl1(&mut self) {
        let mut carry = 0u32;
        for limb in &mut self.limbs {
            let next_carry = *limb >> 31;
            *limb = (*limb << 1) | carry;
            carry = next_carry;
        }
        if carry > 0 {
            self.limbs.push(carry);
        }
    }

    fn sub_assign(&mut self, other: &Self) {
        let mut borrow = 0i64;
        for i in 0..self.limbs.len() {
            let a = self.limbs[i] as i64;
            let b = other.limbs.get(i).copied().unwrap_or(0) as i64;
            let mut diff = a - b - borrow;
            if diff < 0 {
                diff += 1i64 << 32;
                borrow = 1;
            } else {
                borrow = 0;
            }
            self.limbs[i] = diff as u32;
        }
        self.trim();
    }

    fn div_rem(&self, divisor: &Self) -> (Self, Self) {
        debug_assert!(!divisor.is_zero());
        if self.cmp_val(divisor) == std::cmp::Ordering::Less {
            return (Self::zero(), self.clone());
        }
        let mut q = Self::zero();
        let mut r = Self::zero();
        for bit in (0..self.bit_len()).rev() {
            r.shl1();
            if self.get_bit(bit) {
                r.add_u32(1);
            }
            if r.cmp_val(divisor) != std::cmp::Ordering::Less {
                r.sub_assign(divisor);
                q.set_bit(bit);
            }
        }
        q.trim();
        r.trim();
        (q, r)
    }

    fn from_decimal_digits(digits: &str) -> Option<Self> {
        if digits.is_empty() {
            return None;
        }
        let mut acc = Self::zero();
        for b in digits.bytes() {
            if !b.is_ascii_digit() {
                return None;
            }
            acc.mul_u32(10);
            acc.add_u32((b - b'0') as u64);
        }
        Some(acc)
    }

    fn mul_pow10(&mut self, exp: usize) {
        let mut rem = exp;
        while rem >= 9 {
            self.mul_u32(1_000_000_000);
            rem -= 9;
        }
        if rem > 0 {
            self.mul_u32(10u32.pow(rem as u32));
        }
    }

    fn to_u128(&self) -> Option<u128> {
        if self.limbs.len() > 4 {
            return None;
        }
        let mut v = 0u128;
        for (i, &limb) in self.limbs.iter().enumerate() {
            v |= (limb as u128) << (i * 32);
        }
        Some(v)
    }
}

/// Parses a positive rational string in Go `big.Rat.SetString` format (`a/b`, decimal, or scientific).
fn parse_positive_rat(raw: &str) -> Option<(BigUint, BigUint)> {
    let s = raw.trim();
    if s.is_empty() || s.starts_with('-') {
        return None;
    }
    let s = s.strip_prefix('+').unwrap_or(s);
    if let Some((num_s, den_s)) = s.split_once('/') {
        let (n1, d1) = parse_decimal_rat(num_s)?;
        let (n2, d2) = parse_decimal_rat(den_s)?;
        if n1.is_zero() || n2.is_zero() {
            return None;
        }
        return Some((n1.mul(&d2), d1.mul(&n2)));
    }
    let (n, d) = parse_decimal_rat(s)?;
    if n.is_zero() {
        return None;
    }
    Some((n, d))
}

fn parse_decimal_rat(s: &str) -> Option<(BigUint, BigUint)> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    let (mantissa, exp10): (&str, i32) = if let Some(pos) = s.find(['e', 'E']) {
        let exp: i32 = s[pos + 1..].parse().ok()?;
        if exp.abs() > 10_000 {
            return None;
        }
        (&s[..pos], exp)
    } else {
        (s, 0)
    };
    let (whole, frac) = match mantissa.split_once('.') {
        Some((w, f)) => {
            if f.contains('.') {
                return None;
            }
            (w, f)
        }
        None => (mantissa, ""),
    };
    if whole.is_empty() && frac.is_empty() {
        return None;
    }
    let mut digits = String::with_capacity(whole.len() + frac.len());
    digits.push_str(whole);
    digits.push_str(frac);
    let mut num = BigUint::from_decimal_digits(&digits)?;
    let mut den = BigUint::one();
    let total_exp = exp10 - (frac.len() as i32);
    if total_exp > 0 {
        num.mul_pow10(total_exp as usize);
    } else if total_exp < 0 {
        den.mul_pow10((-total_exp) as usize);
    }
    Some((num, den))
}

fn round_rat_to_i64(negative: bool, num: &BigUint, den: &BigUint) -> Result<i64, String> {
    if den.is_zero() {
        return Err("division by zero".to_string());
    }
    let (mut q, mut r) = num.div_rem(den);
    r.shl1();
    if r.cmp_val(den) != std::cmp::Ordering::Less {
        q.add_u32(1);
    }
    let mag = q
        .to_u128()
        .ok_or_else(|| "converted amount is out of range".to_string())?;
    if !negative {
        if mag > i64::MAX as u128 {
            return Err("converted amount is out of range".to_string());
        }
        Ok(mag as i64)
    } else {
        let min_mag = (i64::MAX as u128) + 1;
        if mag > min_mag {
            return Err("converted amount is out of range".to_string());
        }
        if mag == min_mag {
            Ok(i64::MIN)
        } else {
            Ok(-(mag as i64))
        }
    }
}

pub fn multiply_ratio(amount: i64, numerator: i64, denominator: i64) -> Result<i64, String> {
    if denominator <= 0 || numerator < 0 {
        return Err("invalid ratio".to_string());
    }
    let neg = amount < 0;
    let abs_amt = amount.unsigned_abs() as u128;
    let num = BigUint::from_u128(abs_amt).mul(&BigUint::from_u128(numerator as u128));
    let den = BigUint::from_u128(denominator as u128);
    round_rat_to_i64(neg, &num, &den)
}

fn multiply_ratio_u128(amount: i64, numerator: u128, denominator: u128) -> Result<i64, String> {
    if denominator == 0 {
        return Err("invalid ratio".to_string());
    }
    let neg = amount < 0;
    let num = BigUint::from_u128(amount.unsigned_abs() as u128).mul(&BigUint::from_u128(numerator));
    let den = BigUint::from_u128(denominator);
    round_rat_to_i64(neg, &num, &den)
}

// ============================================================================
// Models & API DTOs
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BillingPriceVersion {
    pub id: u64,
    pub client: String,
    pub client_name: String,
    pub region: String,
    pub group: String,
    pub price_micros: i64,
    pub currency: String,
    pub currency_valid: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fx_snapshot_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usd_price_micros: Option<i64>,
    pub billing_cycle_days: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expired_at: Option<DateTime<Utc>>,
    pub effective_from: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_to: Option<DateTime<Utc>>,
    pub source: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BillingFXSnapshot {
    pub id: u64,
    pub provider: String,
    pub base_currency: String,
    pub rates_json: String,
    pub fetched_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BillingEntry {
    pub id: u64,
    pub entry_key: String,
    pub client: String,
    pub client_name: String,
    #[serde(rename = "type")]
    pub entry_type: String,
    pub day: String,
    pub occurred_at: DateTime<Utc>,
    pub original_amount_micros: i64,
    pub original_currency: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fx_snapshot_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usd_amount_micros: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub price_version_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reversal_of: Option<u64>,
    pub source_ref: String,
    pub note: String,
    pub operator: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct FXState {
    pub status: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub provider: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fetched_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AmountBreakdown {
    pub base: String,
    pub extra: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub other: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub one_time: String,
    pub total: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct MonthComposition {
    #[serde(flatten)]
    pub breakdown: AmountBreakdown,
    pub base_percent: String,
    pub extra_percent: String,
    pub other_percent: String,
    pub one_time_percent: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BillingOverview {
    pub currency: String,
    pub timezone: String,
    pub coverage_start: Option<DateTime<FixedOffset>>,
    pub fx: FXState,
    pub summary: OverviewSummary,
    pub monthly_trend: Vec<PeriodAmount>,
    pub pending_fx_entries: i64,
    pub month_composition: MonthComposition,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct OverviewSummary {
    pub today: AmountBreakdown,
    pub month: AmountBreakdown,
    pub year: AmountBreakdown,
    pub remaining_value: String,
    pub expiring_within_30_days: i32,
}

fn is_zero_usize(v: &usize) -> bool {
    *v == 0
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PeriodAmount {
    pub period: String,
    pub base: String,
    pub extra: String,
    pub other: String,
    pub one_time: String,
    pub total: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub status: String,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub server_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub year_over_year: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PageInfo {
    pub page: i32,
    pub page_size: i32,
    pub total: i64,
    pub pages: i32,
}

#[derive(Debug, Clone, Default)]
pub struct ServerQuery {
    pub currency: String,
    pub search: String,
    pub native_currencies: Vec<String>,
    pub regions: Vec<String>,
    pub groups: Vec<String>,
    pub expiry_days: i32,
    pub page: i32,
    pub page_size: i32,
    pub now: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BillingServerRow {
    pub client: String,
    pub name: String,
    pub region: String,
    pub group: String,
    pub original_amount: String,
    pub original_currency: String,
    pub currency_valid: bool,
    pub billing_cycle_days: i32,
    pub billing_status: String,
    pub daily_average: Option<String>,
    pub monthly_average: Option<String>,
    pub yearly_average: Option<String>,
    pub month_base: String,
    pub month_extra: String,
    pub month_total: String,
    pub expired_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub expiry_timezone: String,
    pub remaining_days: Option<i32>,
    pub remaining_value: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerPage {
    pub currency: String,
    pub items: Vec<BillingServerRow>,
    #[serde(rename = "pagination")]
    pub page: PageInfo,
}

#[derive(Debug, Clone, Default)]
pub struct PeriodQuery {
    pub currency: String,
    pub years: Vec<i32>,
    pub clients: Vec<String>,
    pub types: Vec<String>,
    pub native_currencies: Vec<String>,
    pub months: Vec<String>,
    pub page: i32,
    pub page_size: i32,
    pub now: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeriodPage {
    pub currency: String,
    pub coverage_start: Option<DateTime<FixedOffset>>,
    pub items: Vec<PeriodAmount>,
    pub summary: AmountBreakdown,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub monthly_average: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub yearly_average: String,
    pub available_years: Vec<i32>,
    #[serde(rename = "pagination")]
    pub page: PageInfo,
}

#[derive(Debug, Clone, Default)]
pub struct EntryQuery {
    pub currency: String,
    pub client: String,
    pub from: String,
    pub to: String,
    pub types: Vec<String>,
    pub q: String,
    pub page: i32,
    pub page_size: i32,
    pub now: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BillingEntryRow {
    pub id: u64,
    pub client: String,
    pub client_name: String,
    #[serde(rename = "type")]
    pub entry_type: String,
    pub category: String,
    pub day: String,
    pub occurred_at: DateTime<Utc>,
    pub original_amount: String,
    pub original_currency: String,
    pub converted_amount: Option<String>,
    pub converted_currency: String,
    pub pending_fx: bool,
    pub reversal_of: Option<u64>,
    pub note: String,
    pub operator: String,
    pub voidable: bool,
    pub voided: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EntryPage {
    pub currency: String,
    pub items: Vec<BillingEntryRow>,
    #[serde(rename = "pagination")]
    pub page: PageInfo,
}

#[derive(Debug, Clone)]
pub struct TrafficResetInput {
    pub client: String,
    pub amount: String,
    pub currency: String,
    pub occurred_at: Option<DateTime<Utc>>,
    pub note: String,
    pub idempotency_key: String,
    pub operator: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemainingAmount {
    pub value: String,
    pub currency: String,
}

// ============================================================================
// Currency & Time Helpers
// ============================================================================

pub fn beijing_offset() -> FixedOffset {
    FixedOffset::east_opt(8 * 3600).expect("valid +08:00")
}

pub fn beijing_day(value: DateTime<Utc>) -> DateTime<FixedOffset> {
    let local = value.with_timezone(&beijing_offset());
    beijing_offset()
        .with_ymd_and_hms(local.year(), local.month(), local.day(), 0, 0, 0)
        .single()
        .expect("valid fixed offset midnight")
}

pub fn yesterday_in_beijing(now: DateTime<Utc>) -> DateTime<FixedOffset> {
    beijing_day(now) - ChronoDuration::days(1)
}

fn beijing_midnight_ymd(year: i32, month: u32, day: u32) -> DateTime<FixedOffset> {
    beijing_offset()
        .with_ymd_and_hms(year, month, day, 0, 0, 0)
        .single()
        .expect("valid fixed offset date")
}

pub fn normalize_currency(value: &str) -> (String, bool) {
    let trimmed = value.trim();
    let upper = trimmed.to_uppercase();
    let legacy = match upper.as_str() {
        "$" | "US$" | "USD" => Some("USD"),
        "¥" | "￥" | "RMB" | "CNY" => Some("CNY"),
        "€" | "EUR" => Some("EUR"),
        "£" | "GBP" => Some("GBP"),
        "C$" | "CA$" | "CAD" => Some("CAD"),
        "HK$" | "HKD" => Some("HKD"),
        _ => None,
    };
    if let Some(code) = legacy {
        return (code.to_string(), true);
    }
    if upper.len() == 3 && ISO_4217_CODES.binary_search(&upper.as_str()).is_ok() {
        return (upper, true);
    }
    (trimmed.to_string(), false)
}

pub fn canonical_native_currencies(values: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(values.len());
    let mut seen = HashSet::new();
    for v in values {
        let (canonical, ok) = normalize_currency(v);
        if ok && seen.insert(canonical.clone()) {
            out.push(canonical);
        }
    }
    out
}

pub fn parse_amount_micros(value: &str) -> Result<i64, String> {
    let mut s = value.trim();
    if s.is_empty() {
        return Err("amount is empty".to_string());
    }
    let mut negative = false;
    if let Some(rest) = s.strip_prefix('+') {
        s = rest;
    } else if let Some(rest) = s.strip_prefix('-') {
        negative = true;
        s = rest;
    }
    if s.is_empty() || s.matches('.').count() > 1 {
        return Err("invalid amount".to_string());
    }
    let (mut whole, fraction) = match s.split_once('.') {
        Some((w, f)) => (w, f),
        None => (s, ""),
    };
    if whole.is_empty() {
        whole = "0";
    }
    if !whole.bytes().all(|b| b.is_ascii_digit()) {
        return Err("invalid amount".to_string());
    }
    if fraction.len() > 6 {
        return Err("amount supports at most 6 decimal places".to_string());
    }
    if !fraction.bytes().all(|b| b.is_ascii_digit()) {
        return Err("invalid amount".to_string());
    }
    let mut combined = String::with_capacity(whole.len() + 6);
    combined.push_str(whole);
    combined.push_str(fraction);
    for _ in 0..(6 - fraction.len()) {
        combined.push('0');
    }
    let trimmed = combined.trim_start_matches('0');
    if trimmed.is_empty() {
        return Ok(0);
    }
    let big = BigUint::from_decimal_digits(trimmed).ok_or_else(|| "invalid amount".to_string())?;
    let mag = big
        .to_u128()
        .ok_or_else(|| "amount is out of range".to_string())?;
    if !negative {
        if mag > i64::MAX as u128 {
            return Err("amount is out of range".to_string());
        }
        Ok(mag as i64)
    } else {
        let min_mag = (i64::MAX as u128) + 1;
        if mag > min_mag {
            return Err("amount is out of range".to_string());
        }
        if mag == min_mag {
            Ok(i64::MIN)
        } else {
            Ok(-(mag as i64))
        }
    }
}

pub fn micros_from_float(value: f64) -> Result<i64, String> {
    if !value.is_finite() {
        return Err("amount must be finite".to_string());
    }
    parse_amount_micros(&format!("{value:.6}"))
}

pub fn format_amount_micros(value: i64) -> String {
    let neg = value < 0;
    let abs = value.unsigned_abs();
    let prefix = if neg { "-" } else { "" };
    format!(
        "{prefix}{}.{:06}",
        abs / (MICROS_PER_UNIT as u64),
        abs % (MICROS_PER_UNIT as u64)
    )
}

pub fn convert_micros(
    amount: i64,
    from: &str,
    to: &str,
    rates: &HashMap<String, String>,
) -> Result<i64, String> {
    let (from, from_ok) = normalize_currency(from);
    let (to, to_ok) = normalize_currency(to);
    if !from_ok || !to_ok {
        return Err("unsupported currency".to_string());
    }
    if from == to {
        return Ok(amount);
    }
    let (from_num, from_den) = rates
        .get(&from)
        .and_then(|r| parse_positive_rat(r))
        .ok_or_else(|| format!("missing rate for {from}"))?;
    let (to_num, to_den) = rates
        .get(&to)
        .and_then(|r| parse_positive_rat(r))
        .ok_or_else(|| format!("missing rate for {to}"))?;
    let neg = amount < 0;
    let abs_amt = BigUint::from_u128(amount.unsigned_abs() as u128);
    let res_num = abs_amt.mul(&to_num).mul(&from_den);
    let res_den = to_den.mul(&from_num);
    round_rat_to_i64(neg, &res_num, &res_den)
}

fn is_iso_3(s: &str) -> bool {
    s.len() == 3 && s.bytes().all(|b| b.is_ascii_uppercase())
}

pub fn parse_rates_json(raw: &str) -> Result<HashMap<String, String>, String> {
    let rates: HashMap<String, String> =
        serde_json::from_str(raw).map_err(|e| format!("decode rates: {e}"))?;
    for (currency, rate) in &rates {
        if !is_iso_3(currency) {
            return Err(format!("invalid currency {currency:?}"));
        }
        if parse_positive_rat(rate).is_none() {
            return Err(format!("invalid rate for {currency}"));
        }
    }
    if rates.get("USD").map(|s| s.is_empty()).unwrap_or(true) {
        return Err("USD base rate is missing".to_string());
    }
    Ok(rates)
}

pub fn fx_status(snapshot: Option<&BillingFXSnapshot>, now: DateTime<Utc>) -> FXState {
    let Some(snap) = snapshot else {
        return FXState {
            status: "unavailable".to_string(),
            provider: String::new(),
            fetched_at: None,
        };
    };
    let fetched_at = snap.fetched_at;
    let age = now.signed_duration_since(fetched_at);
    let status = if age > ChronoDuration::days(7) {
        "expired"
    } else if age > ChronoDuration::hours(72) {
        "cached"
    } else {
        "latest"
    };
    FXState {
        status: status.to_string(),
        provider: snap.provider.clone(),
        fetched_at: Some(fetched_at),
    }
}

fn parse_fx_response(body: &[u8]) -> Result<BTreeMap<String, String>, String> {
    let parsed: Value =
        serde_json::from_slice(body).map_err(|e| format!("decode reference rates: {e}"))?;
    let base = parsed
        .get("base")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_uppercase();
    let rates_obj = parsed
        .get("rates")
        .and_then(Value::as_object)
        .filter(|m| !m.is_empty())
        .ok_or_else(|| "reference-rate response has an invalid base or empty rates".to_string())?;
    if base != "USD" {
        return Err("reference-rate response has an invalid base or empty rates".to_string());
    }
    let mut rates = BTreeMap::new();
    rates.insert("USD".to_string(), "1".to_string());
    let mut keys: Vec<&String> = rates_obj.keys().collect();
    keys.sort();
    for raw_currency in keys {
        let currency = raw_currency.trim().to_uppercase();
        if !is_iso_3(&currency) {
            return Err(format!(
                "reference-rate response contains invalid currency {raw_currency:?}"
            ));
        }
        let val = &rates_obj[raw_currency];
        let rate_str = match val {
            Value::Number(n) => n.to_string(),
            Value::String(s) => s.clone(),
            _ => {
                return Err(format!(
                    "reference-rate response contains invalid rate for {currency}"
                ));
            }
        };
        if parse_positive_rat(&rate_str).is_none() {
            return Err(format!(
                "reference-rate response contains invalid rate for {currency}"
            ));
        }
        rates.insert(currency, rate_str);
    }
    let missing: Vec<&str> = REQUIRED_FX_CURRENCIES
        .iter()
        .copied()
        .filter(|c| rates.get(*c).and_then(|r| parse_positive_rat(r)).is_none())
        .collect();
    if !missing.is_empty() {
        return Err(format!(
            "reference-rate response is missing {}",
            missing.join(", ")
        ));
    }
    Ok(rates)
}

// ============================================================================
// BillingService
// ============================================================================

pub struct BillingService {
    db: Arc<DbCore>,
    http: reqwest::Client,
}

impl BillingService {
    pub fn new(db: Arc<DbCore>) -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self { db, http }
    }

    pub fn reconcile_stored_currencies(&self) -> Result<(), String> {
        self.db.with_conn_mut(|conn| {
            let tx = conn.transaction()?;
            let mut v_updates = Vec::new();
            {
                let mut stmt =
                    tx.prepare("SELECT id, currency, currency_valid FROM billing_price_versions")?;
                let rows = stmt.query_map([], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, i32>(2)? != 0,
                    ))
                })?;
                for r in rows {
                    let (id, cur, valid) = r?;
                    let (canonical, is_valid) = normalize_currency(&cur);
                    if is_valid && (cur != canonical || !valid) {
                        v_updates.push((id, canonical, is_valid));
                    }
                }
            }
            for (id, canonical, is_valid) in v_updates {
                tx.execute(
                    "UPDATE billing_price_versions SET currency = ?1, currency_valid = ?2 WHERE id = ?3",
                    params![canonical, i32::from(is_valid), id],
                )?;
            }

            let mut e_updates = Vec::new();
            {
                let mut stmt =
                    tx.prepare("SELECT id, original_currency FROM billing_entries")?;
                let rows = stmt.query_map([], |r| {
                    Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))
                })?;
                for r in rows {
                    let (id, cur) = r?;
                    let (canonical, is_valid) = normalize_currency(&cur);
                    if is_valid && cur != canonical {
                        e_updates.push((id, canonical));
                    }
                }
            }
            for (id, canonical) in e_updates {
                tx.execute(
                    "UPDATE billing_entries SET original_currency = ?1 WHERE id = ?2",
                    params![canonical, id],
                )?;
            }
            tx.commit()
        })
    }

    pub fn ensure_initial_price_versions(&self, effective_at: DateTime<Utc>) -> Result<(), String> {
        let mut logic_err: Option<String> = None;
        self.db.with_conn_mut(|conn| {
            let tx = conn.transaction()?;
            let mut clients = Vec::new();
            {
                let mut stmt = tx.prepare(
                    "SELECT uuid, name, region, \"group\", price, billing_cycle, currency, expired_at FROM clients",
                )?;
                let rows = stmt.query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, Option<String>>(1)?.unwrap_or_default(),
                        r.get::<_, Option<String>>(2)?.unwrap_or_default(),
                        r.get::<_, Option<String>>(3)?.unwrap_or_default(),
                        r.get::<_, Option<f64>>(4)?.unwrap_or(0.0),
                        r.get::<_, Option<i32>>(5)?.unwrap_or(0),
                        r.get::<_, Option<String>>(6)?.unwrap_or_default(),
                        parse_db_time_opt(r.get(7)?),
                    ))
                })?;
                for r in rows {
                    clients.push(r?);
                }
            }
            for (uuid, name, region, group, price, cycle, currency, expired_at) in clients {
                let count: i64 = tx.query_row(
                    "SELECT COUNT(*) FROM billing_price_versions WHERE client = ?1",
                    params![uuid],
                    |r| r.get(0),
                )?;
                if count > 0 {
                    continue;
                }
                let snap = ClientBillingFields {
                    uuid,
                    name,
                    region,
                    group,
                    price,
                    billing_cycle: cycle,
                    currency,
                    expired_at,
                };
                match price_version_from_fields(&tx, &snap, PRICE_SOURCE_MIGRATION, effective_at) {
                    Ok(v) => {
                        insert_price_version_tx(&tx, &v)?;
                    }
                    Err(e) => {
                        logic_err = Some(format!(
                            "create initial billing version for {}: {e}",
                            snap.uuid
                        ));
                        return Ok(());
                    }
                }
            }
            tx.commit()
        })?;
        if let Some(e) = logic_err {
            return Err(e);
        }
        Ok(())
    }

    pub fn close_orphaned_price_versions(&self, at: DateTime<Utc>) -> Result<(), String> {
        let at_str = format_db_time(at);
        self.db.with_conn(|conn| {
            conn.execute(
                "UPDATE billing_price_versions SET effective_to = ?1
                 WHERE effective_to IS NULL
                   AND NOT EXISTS (SELECT 1 FROM clients WHERE clients.uuid = billing_price_versions.client)",
                params![at_str],
            )?;
            Ok(())
        })
    }

    pub fn backfill_price_version_fx(&self) -> Result<(), String> {
        self.db.with_conn_mut(|conn| {
            let tx = conn.transaction()?;
            backfill_price_version_fx_conn(&tx)?;
            tx.commit()
        })
    }

    pub fn latest_fx_snapshot(
        &self,
    ) -> Result<Option<(BillingFXSnapshot, HashMap<String, String>)>, String> {
        self.db.with_conn(|conn| {
            let Some(snap) = latest_fx_snapshot_row(conn)? else {
                return Ok(None);
            };
            let rates = parse_rates_json(&snap.rates_json).map_err(|e| {
                rusqlite::Error::FromSqlConversionFailure(
                    0,
                    rusqlite::types::Type::Text,
                    Box::new(std::io::Error::new(std::io::ErrorKind::InvalidData, e)),
                )
            })?;
            Ok(Some((snap, rates)))
        })
    }

    pub async fn refresh_fx(&self, endpoint: &str) -> Result<BillingFXSnapshot, String> {
        let url = if endpoint.trim().is_empty() {
            DEFAULT_FX_ENDPOINT
        } else {
            endpoint.trim()
        };
        let resp = self
            .http
            .get(url)
            .header(reqwest::header::ACCEPT, "application/json")
            .send()
            .await
            .map_err(|e| format!("fetch reference rates: {e}"))?;
        if resp.status() != reqwest::StatusCode::OK {
            return Err(format!(
                "fetch reference rates: HTTP {}",
                resp.status().as_u16()
            ));
        }
        let body = crate::database::return_route::rules::read_response_capped(
            resp,
            MAX_FX_BODY_BYTES,
            "reference-rate response exceeds 1 MB",
        )
        .await
        .map_err(|e| {
            if e == "reference-rate response exceeds 1 MB" {
                e
            } else {
                format!("read reference rates: {e}")
            }
        })?;
        let rates = parse_fx_response(&body)?;
        let encoded =
            serde_json::to_string(&rates).map_err(|e| format!("encode reference rates: {e}"))?;
        let now = Utc::now();
        let now_str = format_db_time(now);
        let snap = self.db.with_conn_mut(|conn| {
            let tx = conn.transaction()?;
            tx.execute(
                "INSERT INTO billing_fx_snapshots (provider, base_currency, rates_json, fetched_at, created_at)
                 VALUES (?1, 'USD', ?2, ?3, ?3)",
                params![FX_PROVIDER, encoded, now_str],
            )?;
            let id = tx.last_insert_rowid() as u64;
            backfill_price_version_fx_conn(&tx)?;
            tx.commit()?;
            Ok(BillingFXSnapshot {
                id,
                provider: FX_PROVIDER.to_string(),
                base_currency: "USD".to_string(),
                rates_json: encoded,
                fetched_at: now,
                created_at: now,
            })
        })?;
        Ok(snap)
    }

    pub async fn apply_upgrade_fx(&self, endpoint: &str) -> Result<(), String> {
        let should_fetch = self.should_fetch_upgrade_fx()?;
        if should_fetch && self.refresh_fx(endpoint).await.is_ok() {
            return Ok(());
        }
        self.backfill_price_version_fx()
    }

    fn should_fetch_upgrade_fx(&self) -> Result<bool, String> {
        self.db.with_conn(|conn| {
            let versions = load_versions_missing_fx(conn)?;
            if versions.is_empty() {
                return Ok(false);
            }
            let Some(snap) = latest_fx_snapshot_row(conn)? else {
                return Ok(true);
            };
            let rates = match parse_rates_json(&snap.rates_json) {
                Ok(r) => r,
                Err(_) => return Ok(true),
            };
            for v in &versions {
                if convert_micros(v.price_micros, &v.currency, "USD", &rates).is_ok() {
                    return Ok(true);
                }
            }
            Ok(false)
        })
    }

    pub fn ensure_accrued_through(&self, through: DateTime<FixedOffset>) -> Result<(), String> {
        let through_day = beijing_day(through.with_timezone(&Utc));
        let mut logic_err: Option<String> = None;
        self.db.with_conn_mut(|conn| {
            let tx = conn.transaction()?;
            if let Err(e) = ensure_accrued_through_tx(&tx, through_day) {
                logic_err = Some(e);
                return Ok(());
            }
            tx.commit()
        })?;
        if let Some(e) = logic_err {
            return Err(e);
        }
        Ok(())
    }

    pub fn create_traffic_reset_entry(
        &self,
        input: TrafficResetInput,
    ) -> Result<BillingEntry, BillingError> {
        self.create_addon_entry(input, ENTRY_TYPE_TRAFFIC_RESET, "traffic-reset:")
    }

    pub fn create_ip_change_entry(
        &self,
        input: TrafficResetInput,
    ) -> Result<BillingEntry, BillingError> {
        self.create_addon_entry(input, ENTRY_TYPE_IP_CHANGE, "ip-change:")
    }

    pub fn create_one_time_fee_entry(
        &self,
        input: TrafficResetInput,
    ) -> Result<BillingEntry, BillingError> {
        self.create_addon_entry(input, ENTRY_TYPE_ADJUSTMENT, "one-time-fee:")
    }

    fn create_addon_entry(
        &self,
        input: TrafficResetInput,
        entry_type: &str,
        key_prefix: &str,
    ) -> Result<BillingEntry, BillingError> {
        if input.client.trim().is_empty() || input.idempotency_key.trim().is_empty() {
            return Err(invalid_input("client and idempotency_key are required"));
        }
        let amount = parse_amount_micros(&input.amount).map_err(invalid_input)?;
        if amount < 0 {
            return Err(invalid_input("amount must not be negative"));
        }
        let entry_key = format!("{key_prefix}{}:{}", input.client, input.idempotency_key);
        let mut out: Option<BillingEntry> = None;
        let mut b_err: Option<BillingError> = None;

        self.db
            .with_conn_mut(|conn| {
                let tx = conn.transaction()?;
                if let Some(existing) = find_entry_by_key(&tx, &entry_key)? {
                    out = Some(existing);
                    return Ok(());
                }
                let client_row: Option<(String, String, String)> = tx
                    .query_row(
                        "SELECT uuid, name, currency FROM clients WHERE uuid = ?1 LIMIT 1",
                        params![input.client],
                        |r| {
                            Ok((
                                r.get::<_, String>(0)?,
                                r.get::<_, Option<String>>(1)?.unwrap_or_default(),
                                r.get::<_, Option<String>>(2)?.unwrap_or_default(),
                            ))
                        },
                    )
                    .optional()?;
                let Some((client_uuid, client_name, client_currency)) = client_row else {
                    b_err = Some(BillingError::NotFound("find client: record not found".into()));
                    return Ok(());
                };
                let currency_source = if input.currency.trim().is_empty() {
                    client_currency.as_str()
                } else {
                    input.currency.as_str()
                };
                let (currency, valid) = normalize_currency(currency_source);
                if !valid {
                    b_err = Some(invalid_input("currency is not a recognized ISO 4217 code"));
                    return Ok(());
                }
                let occurred_at = input.occurred_at.unwrap_or_else(Utc::now);
                let (snap_id, usd_amount) = match snapshot_conversion_conn(&tx, amount, &currency) {
                    Ok(v) => v,
                    Err(e) => {
                        b_err = Some(BillingError::Internal(e));
                        return Ok(());
                    }
                };
                let day = beijing_day(occurred_at).format("%Y-%m-%d").to_string();
                let now = Utc::now();
                let mut entry = BillingEntry {
                    id: 0,
                    entry_key: entry_key.clone(),
                    client: client_uuid,
                    client_name,
                    entry_type: entry_type.to_string(),
                    day,
                    occurred_at,
                    original_amount_micros: amount,
                    original_currency: currency,
                    fx_snapshot_id: snap_id,
                    usd_amount_micros: usd_amount,
                    price_version_id: None,
                    reversal_of: None,
                    source_ref: input.idempotency_key.clone(),
                    note: input.note.trim().to_string(),
                    operator: input.operator.clone(),
                    created_at: now,
                };
                entry.id = insert_billing_entry_tx(&tx, &entry)?;
                tx.commit()?;
                out = Some(entry);
                Ok(())
            })
            .map_err(BillingError::Internal)?;

        if let Some(e) = b_err {
            return Err(e);
        }
        out.ok_or_else(|| BillingError::Internal("failed to create billing entry".into()))
    }

    pub fn void_entry(
        &self,
        id: u64,
        reason: &str,
        operator: &str,
    ) -> Result<BillingEntry, BillingError> {
        let reason = reason.trim();
        if reason.is_empty() {
            return Err(invalid_input("reason is required"));
        }
        let mut out: Option<BillingEntry> = None;
        let mut b_err: Option<BillingError> = None;

        self.db
            .with_conn_mut(|conn| {
                let tx = conn.transaction()?;
                let Some(original) = find_entry_by_id(&tx, id)? else {
                    b_err = Some(BillingError::NotFound("record not found".to_string()));
                    return Ok(());
                };
                if original.entry_type == ENTRY_TYPE_REVERSAL {
                    b_err = Some(invalid_input("a reversal entry cannot be voided"));
                    return Ok(());
                }
                let entry_key = format!("reversal:{}", original.id);
                if let Some(existing) = find_entry_by_key(&tx, &entry_key)? {
                    out = Some(existing);
                    return Ok(());
                }
                let now = Utc::now();
                let mut entry = BillingEntry {
                    id: 0,
                    entry_key,
                    client: original.client.clone(),
                    client_name: original.client_name.clone(),
                    entry_type: ENTRY_TYPE_REVERSAL.to_string(),
                    day: original.day.clone(),
                    occurred_at: now,
                    original_amount_micros: -original.original_amount_micros,
                    original_currency: original.original_currency.clone(),
                    fx_snapshot_id: original.fx_snapshot_id,
                    usd_amount_micros: original.usd_amount_micros.map(|v| -v),
                    price_version_id: None,
                    reversal_of: Some(original.id),
                    source_ref: format!("void:{}", original.id),
                    note: reason.to_string(),
                    operator: operator.to_string(),
                    created_at: now,
                };
                entry.id = insert_billing_entry_tx(&tx, &entry)?;
                tx.commit()?;
                out = Some(entry);
                Ok(())
            })
            .map_err(BillingError::Internal)?;

        if let Some(e) = b_err {
            return Err(e);
        }
        out.ok_or_else(|| BillingError::Internal("failed to void billing entry".into()))
    }

    pub fn get_overview(
        &self,
        currency: &str,
        now: Option<DateTime<Utc>>,
    ) -> Result<BillingOverview, BillingError> {
        let now = now.unwrap_or_else(Utc::now);
        let currency = require_display_currency(currency)?;
        self.backfill_price_version_fx()
            .map_err(BillingError::Internal)?;

        let mut b_err: Option<BillingError> = None;
        let mut out: Option<BillingOverview> = None;
        self.db
            .with_conn_mut(|conn| {
                match get_overview_conn(conn, &currency, now) {
                    Ok(v) => out = Some(v),
                    Err(e) => b_err = Some(e),
                }
                Ok(())
            })
            .map_err(BillingError::Internal)?;

        if let Some(e) = b_err {
            return Err(e);
        }
        Ok(out.unwrap())
    }

    pub fn get_servers(&self, mut query: ServerQuery) -> Result<ServerPage, BillingError> {
        let now = query.now.unwrap_or_else(Utc::now);
        query.now = Some(now);
        let currency = require_display_currency(&query.currency)?;
        query.currency = currency;
        self.backfill_price_version_fx()
            .map_err(BillingError::Internal)?;

        let mut b_err: Option<BillingError> = None;
        let mut out: Option<ServerPage> = None;
        self.db
            .with_conn_mut(|conn| {
                match get_servers_conn(conn, &query) {
                    Ok(v) => out = Some(v),
                    Err(e) => b_err = Some(e),
                }
                Ok(())
            })
            .map_err(BillingError::Internal)?;

        if let Some(e) = b_err {
            return Err(e);
        }
        Ok(out.unwrap())
    }

    pub fn get_monthly(&self, mut query: PeriodQuery) -> Result<PeriodPage, BillingError> {
        let now = query.now.unwrap_or_else(Utc::now);
        query.now = Some(now);
        normalize_monthly_months(&mut query, now)?;
        self.get_periods(query, true)
    }

    pub fn get_yearly(&self, mut query: PeriodQuery) -> Result<PeriodPage, BillingError> {
        let now = query.now.unwrap_or_else(Utc::now);
        query.now = Some(now);
        if query.years.is_empty() {
            query.years = vec![beijing_day(now).year()];
        }
        self.get_periods(query, false)
    }

    fn get_periods(&self, mut query: PeriodQuery, monthly: bool) -> Result<PeriodPage, BillingError> {
        let currency = require_display_currency(&query.currency)?;
        query.currency = currency;
        self.backfill_price_version_fx()
            .map_err(BillingError::Internal)?;

        let mut b_err: Option<BillingError> = None;
        let mut out: Option<PeriodPage> = None;
        self.db
            .with_conn_mut(|conn| {
                match get_periods_conn(conn, &query, monthly) {
                    Ok(v) => out = Some(v),
                    Err(e) => b_err = Some(e),
                }
                Ok(())
            })
            .map_err(BillingError::Internal)?;

        if let Some(e) = b_err {
            return Err(e);
        }
        Ok(out.unwrap())
    }

    pub fn get_entries(&self, mut query: EntryQuery) -> Result<EntryPage, BillingError> {
        let now = query.now.unwrap_or_else(Utc::now);
        query.now = Some(now);
        let currency = require_display_currency(&query.currency)?;
        query.currency = currency;

        let mut b_err: Option<BillingError> = None;
        let mut out: Option<EntryPage> = None;
        self.db
            .with_conn_mut(|conn| {
                match get_entries_conn(conn, &query) {
                    Ok(v) => out = Some(v),
                    Err(e) => b_err = Some(e),
                }
                Ok(())
            })
            .map_err(BillingError::Internal)?;

        if let Some(e) = b_err {
            return Err(e);
        }
        Ok(out.unwrap())
    }

    pub fn remaining_by_client(
        &self,
        now: Option<DateTime<Utc>>,
    ) -> Result<HashMap<String, RemainingAmount>, String> {
        let now = now.unwrap_or_else(Utc::now);
        self.db.with_conn(|conn| {
            let rates = match latest_fx_snapshot_row(conn)? {
                Some(snap) => parse_rates_json(&snap.rates_json).unwrap_or_default(),
                None => HashMap::new(),
            };
            let versions = load_open_price_versions(conn)?;
            let mut out = HashMap::with_capacity(versions.len());
            for v in versions {
                if !v.currency_valid || v.price_micros <= 0 || v.billing_cycle_days <= 0 {
                    continue;
                }
                let (val, _) = remaining_value(&v, &v.currency, &rates, now);
                if let Some(value) = val {
                    out.insert(
                        v.client.clone(),
                        RemainingAmount {
                            value,
                            currency: v.currency,
                        },
                    );
                }
            }
            Ok(out)
        })
    }
}

// ============================================================================
// Transaction helper called from ClientService::save_client_for_dispatch_at
// ============================================================================

struct ClientBillingFields {
    uuid: String,
    name: String,
    region: String,
    group: String,
    price: f64,
    billing_cycle: i32,
    currency: String,
    expired_at: Option<DateTime<Utc>>,
}

/// Atomically captures a new BillingPriceVersion (and automatic `one_time` entry if applicable)
/// inside the same transaction that updates the `clients` row.
pub fn capture_price_version_tx(
    tx: &Transaction<'_>,
    existing: &Client,
    updates: &Map<String, Value>,
    source: &str,
    effective_at: DateTime<Utc>,
) -> Result<(), String> {
    let mut next = ClientBillingFields {
        uuid: existing.uuid.clone(),
        name: existing.name.clone(),
        region: existing.region.clone(),
        group: existing.group.clone(),
        price: existing.price,
        billing_cycle: existing.billing_cycle,
        currency: existing.currency.clone(),
        expired_at: existing.expired_at,
    };

    if let Some(v) = updates.get("price") {
        let f = value_as_finite_f64(v).map_err(|e| format!("price: {e}"))?;
        micros_from_float(f).map_err(|e| format!("price: {e}"))?;
        next.price = f;
    }
    if let Some(v) = updates.get("billing_cycle") {
        let f = value_as_finite_f64(v).map_err(|e| format!("billing_cycle: {e}"))?;
        if f.fract() != 0.0 || f < (i32::MIN as f64) || f > (i32::MAX as f64) {
            return Err("billing_cycle: must be an integer".to_string());
        }
        next.billing_cycle = f as i32;
    }
    if let Some(v) = updates.get("currency") {
        let s = v
            .as_str()
            .ok_or_else(|| "currency must be a string".to_string())?;
        next.currency = s.trim().to_string();
    }
    if let Some(v) = updates.get("expired_at") {
        if v.is_null() {
            next.expired_at = None;
        } else if let Some(s) = v.as_str() {
            let dt = DateTime::parse_from_rfc3339(s)
                .map(|d| d.with_timezone(&Utc))
                .map_err(|_| "expired_at has an unsupported value".to_string())?;
            next.expired_at = Some(dt);
        } else {
            return Err("expired_at has an unsupported value".to_string());
        }
    }
    if let Some(s) = updates.get("name").and_then(Value::as_str) {
        next.name = s.to_string();
    }
    if let Some(s) = updates.get("region").and_then(Value::as_str) {
        next.region = s.to_string();
    }
    if let Some(s) = updates.get("group").and_then(Value::as_str) {
        next.group = s.to_string();
    }

    let changed = next.price != existing.price
        || next.billing_cycle != existing.billing_cycle
        || next.currency != existing.currency
        || next.expired_at != existing.expired_at;
    if !changed {
        return Ok(());
    }

    let eff_str = format_db_time(effective_at);
    tx.execute(
        "UPDATE billing_price_versions SET effective_to = ?1 WHERE client = ?2 AND effective_to IS NULL",
        params![eff_str, existing.uuid],
    )
    .map_err(|e| format!("close previous billing version: {e}"))?;

    let mut version = price_version_from_fields(tx, &next, source, effective_at)?;
    version.id = insert_price_version_tx(tx, &version)
        .map_err(|e| format!("create billing version: {e}"))?;

    if source != PRICE_SOURCE_MIGRATION
        && version.price_micros > 0
        && version.billing_cycle_days == -1
    {
        let price_changed = next.price != existing.price
            || next.billing_cycle != existing.billing_cycle
            || next.currency != existing.currency;
        if price_changed {
            create_one_time_entry_tx(tx, &version, effective_at)?;
        }
    }
    Ok(())
}

fn value_as_finite_f64(v: &Value) -> Result<f64, String> {
    let f = v.as_f64().ok_or_else(|| "must be numeric".to_string())?;
    if !f.is_finite() {
        return Err("must be finite".to_string());
    }
    Ok(f)
}

// ============================================================================
// Internal SQL / Calculation Helpers
// ============================================================================

const PV_COLUMNS: &str = "id, client, client_name, region, \"group\", price_micros, currency, currency_valid, fx_snapshot_id, usd_price_micros, billing_cycle_days, expired_at, effective_from, effective_to, source, created_at";
const ENTRY_COLUMNS: &str = "id, entry_key, client, client_name, type, day, occurred_at, original_amount_micros, original_currency, fx_snapshot_id, usd_amount_micros, price_version_id, reversal_of, source_ref, note, operator, created_at";

fn scan_price_version(r: &Row<'_>) -> rusqlite::Result<BillingPriceVersion> {
    Ok(BillingPriceVersion {
        id: r.get::<_, i64>(0)? as u64,
        client: r.get(1)?,
        client_name: r.get::<_, Option<String>>(2)?.unwrap_or_default(),
        region: r.get::<_, Option<String>>(3)?.unwrap_or_default(),
        group: r.get::<_, Option<String>>(4)?.unwrap_or_default(),
        price_micros: r.get(5)?,
        currency: r.get(6)?,
        currency_valid: r.get::<_, i32>(7)? != 0,
        fx_snapshot_id: r.get::<_, Option<i64>>(8)?.map(|v| v as u64),
        usd_price_micros: r.get(9)?,
        billing_cycle_days: r.get(10)?,
        expired_at: parse_db_time_opt(r.get(11)?),
        effective_from: parse_db_time(r.get(12)?),
        effective_to: parse_db_time_opt(r.get(13)?),
        source: r.get(14)?,
        created_at: parse_db_time(r.get(15)?),
    })
}

fn scan_billing_entry(r: &Row<'_>) -> rusqlite::Result<BillingEntry> {
    Ok(BillingEntry {
        id: r.get::<_, i64>(0)? as u64,
        entry_key: r.get(1)?,
        client: r.get(2)?,
        client_name: r.get::<_, Option<String>>(3)?.unwrap_or_default(),
        entry_type: r.get(4)?,
        day: r.get(5)?,
        occurred_at: parse_db_time(r.get(6)?),
        original_amount_micros: r.get(7)?,
        original_currency: r.get(8)?,
        fx_snapshot_id: r.get::<_, Option<i64>>(9)?.map(|v| v as u64),
        usd_amount_micros: r.get(10)?,
        price_version_id: r.get::<_, Option<i64>>(11)?.map(|v| v as u64),
        reversal_of: r.get::<_, Option<i64>>(12)?.map(|v| v as u64),
        source_ref: r.get::<_, Option<String>>(13)?.unwrap_or_default(),
        note: r.get::<_, Option<String>>(14)?.unwrap_or_default(),
        operator: r.get::<_, Option<String>>(15)?.unwrap_or_default(),
        created_at: parse_db_time(r.get(16)?),
    })
}

fn latest_fx_snapshot_row(conn: &Connection) -> rusqlite::Result<Option<BillingFXSnapshot>> {
    conn.query_row(
        "SELECT id, provider, base_currency, rates_json, fetched_at, created_at
         FROM billing_fx_snapshots ORDER BY fetched_at DESC, id DESC LIMIT 1",
        [],
        |r| {
            Ok(BillingFXSnapshot {
                id: r.get::<_, i64>(0)? as u64,
                provider: r.get(1)?,
                base_currency: r.get(2)?,
                rates_json: r.get(3)?,
                fetched_at: parse_db_time(r.get(4)?),
                created_at: parse_db_time(r.get(5)?),
            })
        },
    )
    .optional()
}

fn snapshot_conversion_conn(
    conn: &Connection,
    amount_micros: i64,
    currency: &str,
) -> Result<(Option<u64>, Option<i64>), String> {
    let Some(snap) = latest_fx_snapshot_row(conn).map_err(|e| e.to_string())? else {
        return Ok((None, None));
    };
    let rates = parse_rates_json(&snap.rates_json)?;
    match convert_micros(amount_micros, currency, "USD", &rates) {
        Ok(usd) => Ok((Some(snap.id), Some(usd))),
        Err(_) => Ok((None, None)),
    }
}

fn price_version_from_fields(
    conn: &Connection,
    c: &ClientBillingFields,
    source: &str,
    effective_at: DateTime<Utc>,
) -> Result<BillingPriceVersion, String> {
    let price_micros = micros_from_float(c.price)?;
    let (currency, valid) = normalize_currency(&c.currency);
    let mut version = BillingPriceVersion {
        id: 0,
        client: c.uuid.clone(),
        client_name: c.name.clone(),
        region: c.region.clone(),
        group: c.group.clone(),
        price_micros,
        currency,
        currency_valid: valid,
        fx_snapshot_id: None,
        usd_price_micros: None,
        billing_cycle_days: c.billing_cycle,
        expired_at: c.expired_at,
        effective_from: effective_at,
        effective_to: None,
        source: source.to_string(),
        created_at: Utc::now(),
    };
    attach_price_version_fx(conn, &mut version)?;
    Ok(version)
}

fn attach_price_version_fx(
    conn: &Connection,
    version: &mut BillingPriceVersion,
) -> Result<(), String> {
    if version.price_micros <= 0 || !version.currency_valid {
        return Ok(());
    }
    if version.fx_snapshot_id.is_some() && version.usd_price_micros.is_some() {
        return Ok(());
    }
    let (snap_id, usd) = snapshot_conversion_conn(conn, version.price_micros, &version.currency)?;
    version.fx_snapshot_id = snap_id;
    version.usd_price_micros = usd;
    Ok(())
}

fn load_versions_missing_fx(conn: &Connection) -> rusqlite::Result<Vec<BillingPriceVersion>> {
    let mut stmt = conn.prepare(&format!(
        "SELECT {PV_COLUMNS} FROM billing_price_versions
         WHERE fx_snapshot_id IS NULL AND price_micros > 0 AND currency_valid = 1"
    ))?;
    let rows = stmt.query_map([], scan_price_version)?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

fn backfill_price_version_fx_conn(conn: &Connection) -> rusqlite::Result<()> {
    let mut versions = load_versions_missing_fx(conn)?;
    for v in &mut versions {
        if attach_price_version_fx(conn, v).is_err() {
            continue;
        }
        if let Some(snap_id) = v.fx_snapshot_id {
            conn.execute(
                "UPDATE billing_price_versions SET fx_snapshot_id = ?1, usd_price_micros = ?2 WHERE id = ?3",
                params![snap_id as i64, v.usd_price_micros, v.id as i64],
            )?;
        }
    }
    Ok(())
}

fn insert_price_version_tx(
    tx: &Transaction<'_>,
    v: &BillingPriceVersion,
) -> rusqlite::Result<u64> {
    tx.execute(
        "INSERT INTO billing_price_versions (
            client, client_name, region, \"group\", price_micros, currency, currency_valid,
            fx_snapshot_id, usd_price_micros, billing_cycle_days, expired_at,
            effective_from, effective_to, source, created_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
        params![
            v.client,
            v.client_name,
            v.region,
            v.group,
            v.price_micros,
            v.currency,
            i32::from(v.currency_valid),
            v.fx_snapshot_id.map(|id| id as i64),
            v.usd_price_micros,
            v.billing_cycle_days,
            v.expired_at.map(format_db_time),
            format_db_time(v.effective_from),
            v.effective_to.map(format_db_time),
            v.source,
            format_db_time(v.created_at),
        ],
    )?;
    Ok(tx.last_insert_rowid() as u64)
}

fn find_entry_by_key(conn: &Connection, key: &str) -> rusqlite::Result<Option<BillingEntry>> {
    conn.query_row(
        &format!("SELECT {ENTRY_COLUMNS} FROM billing_entries WHERE entry_key = ?1 LIMIT 1"),
        params![key],
        scan_billing_entry,
    )
    .optional()
}

fn find_entry_by_id(conn: &Connection, id: u64) -> rusqlite::Result<Option<BillingEntry>> {
    conn.query_row(
        &format!("SELECT {ENTRY_COLUMNS} FROM billing_entries WHERE id = ?1 LIMIT 1"),
        params![id as i64],
        scan_billing_entry,
    )
    .optional()
}

fn insert_billing_entry_tx(tx: &Transaction<'_>, e: &BillingEntry) -> rusqlite::Result<u64> {
    tx.execute(
        "INSERT INTO billing_entries (
            entry_key, client, client_name, type, day, occurred_at,
            original_amount_micros, original_currency, fx_snapshot_id, usd_amount_micros,
            price_version_id, reversal_of, source_ref, note, operator, created_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
        params![
            e.entry_key,
            e.client,
            e.client_name,
            e.entry_type,
            e.day,
            format_db_time(e.occurred_at),
            e.original_amount_micros,
            e.original_currency,
            e.fx_snapshot_id.map(|id| id as i64),
            e.usd_amount_micros,
            e.price_version_id.map(|id| id as i64),
            e.reversal_of.map(|id| id as i64),
            e.source_ref,
            e.note,
            e.operator,
            format_db_time(e.created_at),
        ],
    )?;
    Ok(tx.last_insert_rowid() as u64)
}

fn insert_billing_entry_ignore_tx(
    tx: &Transaction<'_>,
    e: &BillingEntry,
) -> rusqlite::Result<()> {
    tx.execute(
        "INSERT OR IGNORE INTO billing_entries (
            entry_key, client, client_name, type, day, occurred_at,
            original_amount_micros, original_currency, fx_snapshot_id, usd_amount_micros,
            price_version_id, reversal_of, source_ref, note, operator, created_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
        params![
            e.entry_key,
            e.client,
            e.client_name,
            e.entry_type,
            e.day,
            format_db_time(e.occurred_at),
            e.original_amount_micros,
            e.original_currency,
            e.fx_snapshot_id.map(|id| id as i64),
            e.usd_amount_micros,
            e.price_version_id.map(|id| id as i64),
            e.reversal_of.map(|id| id as i64),
            e.source_ref,
            e.note,
            e.operator,
            format_db_time(e.created_at),
        ],
    )?;
    Ok(())
}

fn create_one_time_entry_tx(
    tx: &Transaction<'_>,
    version: &BillingPriceVersion,
    occurred_at: DateTime<Utc>,
) -> Result<BillingEntry, String> {
    let entry_key = format!("one-time:{}:{}", version.client, version.id);
    if let Some(existing) = find_entry_by_key(tx, &entry_key).map_err(|e| e.to_string())? {
        return Ok(existing);
    }
    let (snap_id, usd_amount) =
        snapshot_conversion_conn(tx, version.price_micros, &version.currency)?;
    let now = Utc::now();
    let mut entry = BillingEntry {
        id: 0,
        entry_key,
        client: version.client.clone(),
        client_name: version.client_name.clone(),
        entry_type: ENTRY_TYPE_ONE_TIME.to_string(),
        day: beijing_day(occurred_at).format("%Y-%m-%d").to_string(),
        occurred_at,
        original_amount_micros: version.price_micros,
        original_currency: version.currency.clone(),
        fx_snapshot_id: snap_id,
        usd_amount_micros: usd_amount,
        price_version_id: Some(version.id),
        reversal_of: None,
        source_ref: format!("price-version:{}", version.id),
        note: "one-time billing configuration".to_string(),
        operator: String::new(),
        created_at: now,
    };
    entry.id = insert_billing_entry_tx(tx, &entry).map_err(|e| e.to_string())?;
    Ok(entry)
}

// ============================================================================
// Accrual & Committed Cycles
// ============================================================================

fn ensure_accrued_through_tx(
    tx: &Transaction<'_>,
    through: DateTime<FixedOffset>,
) -> Result<(), String> {
    let mut stmt = tx
        .prepare(&format!(
            "SELECT {PV_COLUMNS} FROM billing_price_versions
             WHERE price_micros > 0 AND billing_cycle_days > 0 AND currency_valid = 1
             ORDER BY effective_from ASC, id ASC"
        ))
        .map_err(|e| format!("list billing price versions: {e}"))?;
    let versions: Vec<BillingPriceVersion> = stmt
        .query_map([], scan_price_version)
        .map_err(|e| format!("list billing price versions: {e}"))?
        .collect::<rusqlite::Result<_>>()
        .map_err(|e| format!("list billing price versions: {e}"))?;
    drop(stmt);

    for version in versions {
        let first_day = beijing_day(version.effective_from);
        let mut last_day = through;
        if let Some(eff_to) = version.effective_to {
            let v_last = beijing_day(eff_to - ChronoDuration::nanoseconds(1));
            if v_last < last_day {
                last_day = v_last;
            }
        }
        if let Some(exp) = version.expired_at {
            let e_last = beijing_day(exp - ChronoDuration::nanoseconds(1));
            if e_last < last_day {
                last_day = e_last;
            }
        }
        let mut day = first_day;
        while day <= last_day {
            let next_day = day + ChronoDuration::days(1);
            if let Some(entry) = accrual_entry_for_interval(tx, &version, day, next_day)? {
                insert_billing_entry_ignore_tx(tx, &entry)
                    .map_err(|e| format!("persist billing accrual {}: {e}", entry.entry_key))?;
            }
            day = next_day;
        }
    }
    Ok(())
}

fn current_day_accruals_conn(
    conn: &Connection,
    now: DateTime<Utc>,
) -> Result<Vec<BillingEntry>, String> {
    let day_start = beijing_day(now);
    let day_end = day_start + ChronoDuration::days(1);
    let mut stmt = conn
        .prepare(&format!(
            "SELECT {PV_COLUMNS} FROM billing_price_versions
             WHERE price_micros > 0 AND billing_cycle_days > 0 AND currency_valid = 1
               AND effective_from < ?1
               AND (effective_to IS NULL OR effective_to > ?2)
             ORDER BY effective_from ASC, id ASC"
        ))
        .map_err(|e| format!("list current billing versions: {e}"))?;
    let versions: Vec<BillingPriceVersion> = stmt
        .query_map(
            params![
                format_db_time(day_end.with_timezone(&Utc)),
                format_db_time(day_start.with_timezone(&Utc))
            ],
            scan_price_version,
        )
        .map_err(|e| format!("list current billing versions: {e}"))?
        .collect::<rusqlite::Result<_>>()
        .map_err(|e| format!("list current billing versions: {e}"))?;
    drop(stmt);

    let mut entries = Vec::with_capacity(versions.len());
    for v in versions {
        if let Some(entry) = accrual_entry_for_interval(conn, &v, day_start, day_end)? {
            entries.push(entry);
        }
    }
    Ok(entries)
}

fn duration_nanos_u128(start: DateTime<Utc>, end: DateTime<Utc>) -> u128 {
    let d = end.signed_duration_since(start);
    let secs = d.num_seconds();
    if secs < 0 {
        return 0;
    }
    let rem = d - ChronoDuration::seconds(secs);
    let sub_ns = rem.num_nanoseconds().unwrap_or(0).max(0) as u128;
    (secs as u128) * 1_000_000_000 + sub_ns
}

fn accrual_entry_for_interval(
    conn: &Connection,
    version: &BillingPriceVersion,
    interval_start: DateTime<FixedOffset>,
    interval_end: DateTime<FixedOffset>,
) -> Result<Option<BillingEntry>, String> {
    let mut start = interval_start.with_timezone(&Utc);
    let mut end = interval_end.with_timezone(&Utc);
    if version.effective_from > start {
        start = version.effective_from;
    }
    if let Some(eff_to) = version.effective_to {
        if eff_to < end {
            end = eff_to;
        }
    }
    if let Some(exp) = version.expired_at {
        if exp < end {
            end = exp;
        }
    }
    if end <= start {
        return Ok(None);
    }
    let nanos = duration_nanos_u128(start, end);
    let cycle_nanos = (version.billing_cycle_days as u128) * 86_400_000_000_000u128;
    let amount = multiply_ratio_u128(version.price_micros, nanos, cycle_nanos)
        .map_err(|e| format!("calculate accrual for price version {}: {e}", version.id))?;
    if amount == 0 {
        return Ok(None);
    }
    let (mut snap_id, mut usd_amount) = locked_conversion_from_version(version, amount)?;
    if snap_id.is_none() {
        let (s, u) = snapshot_conversion_conn(conn, amount, &version.currency)?;
        snap_id = s;
        usd_amount = u;
    }
    let day = beijing_day(interval_start.with_timezone(&Utc))
        .format("%Y-%m-%d")
        .to_string();
    Ok(Some(BillingEntry {
        id: 0,
        entry_key: format!("base:{}:{}:{}", version.client, day, version.id),
        client: version.client.clone(),
        client_name: version.client_name.clone(),
        entry_type: ENTRY_TYPE_BASE_ACCRUAL.to_string(),
        day,
        occurred_at: end,
        original_amount_micros: amount,
        original_currency: version.currency.clone(),
        fx_snapshot_id: snap_id,
        usd_amount_micros: usd_amount,
        price_version_id: Some(version.id),
        reversal_of: None,
        source_ref: format!("price-version:{}", version.id),
        note: "daily cost accrual".to_string(),
        operator: String::new(),
        created_at: Utc::now(),
    }))
}

fn locked_conversion_from_version(
    version: &BillingPriceVersion,
    native_amount: i64,
) -> Result<(Option<u64>, Option<i64>), String> {
    let (Some(usd_price), Some(snap_id)) = (version.usd_price_micros, version.fx_snapshot_id)
    else {
        return Ok((None, None));
    };
    if version.price_micros == 0 {
        return Ok((None, None));
    }
    let usd = multiply_ratio(usd_price, native_amount, version.price_micros)?;
    Ok((Some(snap_id), Some(usd)))
}

struct ClientBillingMeta {
    schedule: trafficreset::Schedule,
}

struct CommittedCycle {
    start: DateTime<Utc>,
    #[allow(dead_code)]
    end: DateTime<Utc>,
    client: String,
    version: BillingPriceVersion,
    amount: i64,
    native_amount: i64,
}

fn normalized_reset_day(day: Option<i32>) -> i32 {
    match day {
        Some(d) if (1..=31).contains(&d) => d,
        _ => 1,
    }
}

fn list_billable_versions(
    conn: &Connection,
    clients: &[String],
    native_currencies: &[String],
) -> rusqlite::Result<Vec<BillingPriceVersion>> {
    let mut sql = format!(
        "SELECT {PV_COLUMNS} FROM billing_price_versions
         WHERE price_micros > 0 AND billing_cycle_days > 0 AND currency_valid = 1
           AND EXISTS (SELECT 1 FROM clients WHERE clients.uuid = billing_price_versions.client)"
    );
    let mut bound: Vec<String> = Vec::new();
    if !clients.is_empty() {
        let ph: Vec<String> = clients
            .iter()
            .enumerate()
            .map(|(i, _)| format!("?{}", bound.len() + i + 1))
            .collect();
        sql.push_str(&format!(" AND client IN ({})", ph.join(",")));
        bound.extend(clients.iter().cloned());
    }
    if !native_currencies.is_empty() {
        let canonical = canonical_native_currencies(native_currencies);
        if canonical.is_empty() {
            return Ok(Vec::new());
        }
        let ph: Vec<String> = canonical
            .iter()
            .enumerate()
            .map(|(i, _)| format!("?{}", bound.len() + i + 1))
            .collect();
        sql.push_str(&format!(" AND currency IN ({})", ph.join(",")));
        bound.extend(canonical);
    }
    sql.push_str(" ORDER BY effective_from ASC, id ASC");
    let mut stmt = conn.prepare(&sql)?;
    let refs: Vec<&dyn rusqlite::ToSql> = bound.iter().map(|s| s as &dyn rusqlite::ToSql).collect();
    let rows = stmt.query_map(refs.as_slice(), scan_price_version)?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

fn load_open_price_versions(conn: &Connection) -> rusqlite::Result<Vec<BillingPriceVersion>> {
    let mut stmt = conn.prepare(&format!(
        "SELECT {PV_COLUMNS} FROM billing_price_versions WHERE effective_to IS NULL"
    ))?;
    let rows = stmt.query_map([], scan_price_version)?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

fn load_client_billing_meta(
    conn: &Connection,
    clients: &[String],
) -> rusqlite::Result<HashMap<String, ClientBillingMeta>> {
    let mut sql =
        "SELECT uuid, traffic_reset_day, traffic_reset_time, traffic_reset_timezone FROM clients"
            .to_string();
    let mut bound: Vec<String> = Vec::new();
    if !clients.is_empty() {
        let ph: Vec<String> = (1..=clients.len()).map(|i| format!("?{i}")).collect();
        sql.push_str(&format!(" WHERE uuid IN ({})", ph.join(",")));
        bound.extend(clients.iter().cloned());
    }
    let mut stmt = conn.prepare(&sql)?;
    let refs: Vec<&dyn rusqlite::ToSql> = bound.iter().map(|s| s as &dyn rusqlite::ToSql).collect();
    let rows = stmt.query_map(refs.as_slice(), |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, Option<i32>>(1)?,
            r.get::<_, Option<String>>(2)?.unwrap_or_default(),
            r.get::<_, Option<String>>(3)?.unwrap_or_default(),
        ))
    })?;
    let mut out = HashMap::new();
    for r in rows {
        let (uuid, day, clock, tz) = r?;
        let d = normalized_reset_day(day);
        out.insert(
            uuid,
            ClientBillingMeta {
                schedule: trafficreset::Schedule::from_fields(Some(d), &clock, &tz),
            },
        );
    }
    Ok(out)
}

fn load_client_names(
    conn: &Connection,
    clients: &[String],
) -> rusqlite::Result<HashMap<String, String>> {
    let mut sql = "SELECT uuid, name FROM clients".to_string();
    let mut bound: Vec<String> = Vec::new();
    if !clients.is_empty() {
        let ph: Vec<String> = (1..=clients.len()).map(|i| format!("?{i}")).collect();
        sql.push_str(&format!(" WHERE uuid IN ({})", ph.join(",")));
        bound.extend(clients.iter().cloned());
    }
    let mut stmt = conn.prepare(&sql)?;
    let refs: Vec<&dyn rusqlite::ToSql> = bound.iter().map(|s| s as &dyn rusqlite::ToSql).collect();
    let rows = stmt.query_map(refs.as_slice(), |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, Option<String>>(1)?.unwrap_or_default(),
        ))
    })?;
    let mut out = HashMap::new();
    for r in rows {
        let (uuid, name) = r?;
        out.insert(uuid, name);
    }
    Ok(out)
}

fn load_fx_snapshots_by_ids(
    conn: &Connection,
    ids: &[u64],
) -> rusqlite::Result<HashMap<u64, HashMap<String, String>>> {
    let mut out = HashMap::new();
    if ids.is_empty() {
        return Ok(out);
    }
    let ph: Vec<String> = (1..=ids.len()).map(|i| format!("?{i}")).collect();
    let sql = format!(
        "SELECT id, rates_json FROM billing_fx_snapshots WHERE id IN ({})",
        ph.join(",")
    );
    let mut stmt = conn.prepare(&sql)?;
    let vals: Vec<i64> = ids.iter().map(|&id| id as i64).collect();
    let refs: Vec<&dyn rusqlite::ToSql> = vals.iter().map(|v| v as &dyn rusqlite::ToSql).collect();
    let rows = stmt.query_map(refs.as_slice(), |r| {
        Ok((r.get::<_, i64>(0)? as u64, r.get::<_, String>(1)?))
    })?;
    for r in rows {
        let (id, raw) = r?;
        if let Ok(rates) = parse_rates_json(&raw) {
            out.insert(id, rates);
        }
    }
    Ok(out)
}

fn load_version_fx_snapshots(
    conn: &Connection,
    versions: &[BillingPriceVersion],
) -> rusqlite::Result<HashMap<u64, HashMap<String, String>>> {
    let mut seen = HashSet::new();
    let mut ids = Vec::new();
    for v in versions {
        if let Some(id) = v.fx_snapshot_id {
            if seen.insert(id) {
                ids.push(id);
            }
        }
    }
    load_fx_snapshots_by_ids(conn, &ids)
}

fn billing_cycle_months(days: i32) -> i32 {
    match days {
        30 => 1,
        90..=92 => 3,
        180..=184 => 6,
        365 | 366 => 12,
        730 | 731 => 24,
        1095 | 1096 => 36,
        _ => {
            if days <= 0 {
                1
            } else {
                ((days + 15) / 30).max(1)
            }
        }
    }
}

fn cycle_average_micros(version: &BillingPriceVersion) -> Result<(i64, i64, i64), String> {
    if version.billing_cycle_days <= 0 || version.price_micros <= 0 {
        return Ok((0, 0, 0));
    }
    let daily = multiply_ratio(version.price_micros, 1, version.billing_cycle_days as i64)?;
    let months = billing_cycle_months(version.billing_cycle_days) as i64;
    let monthly = multiply_ratio(version.price_micros, 1, months)?;
    let yearly = multiply_ratio(version.price_micros, 12, months)?;
    Ok((daily, monthly, yearly))
}

fn convert_locked_micros(
    native_amount: i64,
    version: &BillingPriceVersion,
    to: &str,
    snapshots: &HashMap<u64, HashMap<String, String>>,
) -> Option<i64> {
    if version.currency == to {
        return Some(native_amount);
    }
    if native_amount == 0 {
        return Some(0);
    }
    let snap_id = version.fx_snapshot_id?;
    let rates = snapshots.get(&snap_id)?;
    if rates.is_empty() {
        return None;
    }
    convert_micros(native_amount, &version.currency, to, rates).ok()
}

fn paid_until(version: &BillingPriceVersion) -> Option<DateTime<Utc>> {
    let mut end = version.effective_to;
    if let Some(exp) = version.expired_at {
        if end.map(|e| exp < e).unwrap_or(true) {
            end = Some(exp);
        }
    }
    end
}

fn version_overlaps_cycle(
    version: &BillingPriceVersion,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
) -> bool {
    if version.price_micros <= 0 || version.billing_cycle_days <= 0 || !version.currency_valid {
        return false;
    }
    if version.effective_from >= end {
        return false;
    }
    if let Some(eff_to) = version.effective_to {
        if eff_to <= start {
            return false;
        }
    }
    if let Some(exp) = version.expired_at {
        if exp <= start {
            return false;
        }
    }
    true
}

fn latest_version_for_cycle<'a>(
    versions: &'a [BillingPriceVersion],
    client: &str,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
) -> Option<&'a BillingPriceVersion> {
    let mut best: Option<&BillingPriceVersion> = None;
    for v in versions {
        if v.client != client || !version_overlaps_cycle(v, start, end) {
            continue;
        }
        let better = match best {
            None => true,
            Some(b) => {
                v.effective_from > b.effective_from
                    || (v.effective_from == b.effective_from && v.id > b.id)
            }
        };
        if better {
            best = Some(v);
        }
    }
    best
}

fn iter_cycle_starts(
    schedule: &trafficreset::Schedule,
    from: DateTime<Utc>,
    until: DateTime<Utc>,
) -> Vec<DateTime<Utc>> {
    if from >= until {
        return Vec::new();
    }
    let Some(mut start) = schedule.last(from) else {
        return Vec::new();
    };
    let mut starts = Vec::with_capacity(24);
    for _ in 0..240 {
        if start >= until {
            break;
        }
        starts.push(start);
        match schedule.next(start) {
            Some(next) => start = next,
            None => break,
        }
    }
    starts
}

fn display_horizon(now: DateTime<Utc>, years: &[i32]) -> DateTime<Utc> {
    let mut year = beijing_day(now).year();
    for &y in years {
        if y > year {
            year = y;
        }
    }
    beijing_midnight_ymd(year + 1, 1, 1).with_timezone(&Utc)
}

fn committed_horizon(
    now: DateTime<Utc>,
    years: &[i32],
    versions: &[BillingPriceVersion],
) -> DateTime<Utc> {
    let mut horizon = display_horizon(now, years);
    for v in versions {
        if let Some(paid) = paid_until(v) {
            if paid > horizon {
                let py = beijing_day(paid).year();
                horizon = beijing_midnight_ymd(py + 1, 1, 1).with_timezone(&Utc);
            }
        }
    }
    horizon
}

fn earliest_effective(versions: &[BillingPriceVersion], fallback: DateTime<Utc>) -> DateTime<Utc> {
    let mut from = fallback;
    for v in versions {
        if v.effective_from < from {
            from = v.effective_from;
        }
    }
    from
}

fn walk_committed_cycles(
    versions: &[BillingPriceVersion],
    meta: &HashMap<String, ClientBillingMeta>,
    currency: &str,
    snapshots: &HashMap<u64, HashMap<String, String>>,
    from: DateTime<Utc>,
    until: DateTime<Utc>,
) -> Result<Vec<CommittedCycle>, String> {
    let mut clients = HashSet::new();
    for v in versions {
        clients.insert(v.client.as_str());
    }
    let mut result = Vec::with_capacity(clients.len() * 12);
    for client in clients {
        let reset = meta
            .get(client)
            .map(|m| m.schedule.clone())
            .unwrap_or_else(|| trafficreset::Schedule::from_fields(Some(1), "", ""));
        for start in iter_cycle_starts(&reset, from, until) {
            let Some(mut end) = reset.next(start) else {
                continue;
            };
            let Some(version) = latest_version_for_cycle(versions, client, start, end) else {
                continue;
            };
            if let Some(paid) = paid_until(version) {
                if start >= paid {
                    continue;
                }
                if paid < end {
                    end = paid;
                }
            }
            let (_, monthly_native, _) = cycle_average_micros(version)?;
            let Some(amount) = convert_locked_micros(monthly_native, version, currency, snapshots)
            else {
                continue;
            };
            result.push(CommittedCycle {
                start,
                end,
                client: client.to_string(),
                version: version.clone(),
                amount,
                native_amount: monthly_native,
            });
        }
    }
    Ok(result)
}

fn version_active_on_day(
    version: &BillingPriceVersion,
    day_start: DateTime<Utc>,
    day_end: DateTime<Utc>,
) -> bool {
    if version.price_micros <= 0 || version.billing_cycle_days <= 0 || !version.currency_valid {
        return false;
    }
    if version.effective_from >= day_end {
        return false;
    }
    if let Some(eff_to) = version.effective_to {
        if eff_to <= day_start {
            return false;
        }
    }
    if let Some(exp) = version.expired_at {
        if exp <= day_start {
            return false;
        }
    }
    true
}

// ============================================================================
// Query Engine
// ============================================================================

#[derive(Default, Clone, Copy)]
struct AmountAccumulator {
    base: i64,
    extra: i64,
    other: i64,
    one_time: i64,
    total: i64,
}

impl AmountAccumulator {
    fn add_category(&mut self, category: &str, amount: i64) {
        match category {
            ENTRY_TYPE_BASE_ACCRUAL | ENTRY_TYPE_ONE_TIME => self.base += amount,
            ENTRY_TYPE_TRAFFIC_RESET => self.extra += amount,
            ENTRY_TYPE_IP_CHANGE => self.other += amount,
            ENTRY_TYPE_ADJUSTMENT => self.one_time += amount,
            _ => {}
        }
        self.total += amount;
    }

    fn add_acc(&mut self, other: AmountAccumulator) {
        self.base += other.base;
        self.extra += other.extra;
        self.other += other.other;
        self.one_time += other.one_time;
        self.total += other.total;
    }

    fn formatted(&self) -> AmountBreakdown {
        AmountBreakdown {
            base: format_amount_micros(self.base),
            extra: format_amount_micros(self.extra),
            other: format_amount_micros(self.other),
            one_time: format_amount_micros(self.one_time),
            total: format_amount_micros(self.total),
        }
    }

    fn composition(&self) -> MonthComposition {
        let mut out = MonthComposition {
            breakdown: self.formatted(),
            ..Default::default()
        };
        if self.total != 0 {
            out.base_percent = percent_string(self.base, self.total);
            out.extra_percent = percent_string(self.extra, self.total);
            out.other_percent = percent_string(self.other, self.total);
            out.one_time_percent = percent_string(self.one_time, self.total);
        }
        out
    }

    fn period_row(&self, period: String) -> PeriodAmount {
        PeriodAmount {
            period,
            base: format_amount_micros(self.base),
            extra: format_amount_micros(self.extra),
            other: format_amount_micros(self.other),
            one_time: format_amount_micros(self.one_time),
            total: format_amount_micros(self.total),
            ..Default::default()
        }
    }
}

fn percent_string(part: i64, total: i64) -> String {
    format!("{:.2}", (part as f64) * 100.0 / (total as f64))
}

struct CalculatedEntry {
    entry: BillingEntry,
    category: String,
}

fn require_display_currency(value: &str) -> Result<String, BillingError> {
    let raw = if value.trim().is_empty() {
        "CNY"
    } else {
        value.trim()
    };
    let (norm, valid) = normalize_currency(raw);
    if !valid || (norm != "CNY" && norm != "USD") {
        return Err(invalid_input("currency must be CNY or USD"));
    }
    Ok(norm)
}

fn normalize_page(page: i32, size: i32) -> (i32, i32) {
    let p = page.max(1);
    let s = if size < 1 { 10 } else { size.min(100) };
    (p, s)
}

fn page_bounds(total: usize, page: i32, size: i32) -> (usize, usize) {
    let start = (((page - 1) as usize) * (size as usize)).min(total);
    let end = (start + (size as usize)).min(total);
    (start, end)
}

fn page_info(total: usize, page: i32, size: i32) -> PageInfo {
    let pages = if total > 0 {
        ((total as i64 + size as i64 - 1) / size as i64) as i32
    } else {
        0
    };
    PageInfo {
        page,
        page_size: size,
        total: total as i64,
        pages,
    }
}

fn string_set(values: &[String]) -> HashSet<String> {
    values
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

fn int_set(values: &[i32]) -> HashSet<i32> {
    values.iter().copied().filter(|&v| v > 0).collect()
}

fn converted_entry_amount(
    entry: &BillingEntry,
    currency: &str,
    snapshots: &HashMap<u64, HashMap<String, String>>,
) -> Option<i64> {
    if entry.original_currency == currency {
        return Some(entry.original_amount_micros);
    }
    let snap_id = entry.fx_snapshot_id?;
    let rates = snapshots.get(&snap_id)?;
    if rates.is_empty() {
        return None;
    }
    convert_micros(
        entry.original_amount_micros,
        &entry.original_currency,
        currency,
        rates,
    )
    .ok()
}

fn reversed_original_ids(
    conn: &Connection,
    clients: &[String],
) -> rusqlite::Result<HashSet<u64>> {
    let mut sql =
        "SELECT reversal_of FROM billing_entries WHERE type = ?1 AND reversal_of IS NOT NULL"
            .to_string();
    let mut bound: Vec<String> = vec![ENTRY_TYPE_REVERSAL.to_string()];
    if !clients.is_empty() {
        let ph: Vec<String> = clients
            .iter()
            .enumerate()
            .map(|(i, _)| format!("?{}", i + 2))
            .collect();
        sql.push_str(&format!(" AND client IN ({})", ph.join(",")));
        bound.extend(clients.iter().cloned());
    }
    let mut stmt = conn.prepare(&sql)?;
    let refs: Vec<&dyn rusqlite::ToSql> = bound.iter().map(|s| s as &dyn rusqlite::ToSql).collect();
    let rows = stmt.query_map(refs.as_slice(), |r| r.get::<_, i64>(0))?;
    let mut out = HashSet::new();
    for r in rows {
        out.insert(r? as u64);
    }
    Ok(out)
}

fn coverage_start(conn: &Connection) -> rusqlite::Result<Option<DateTime<FixedOffset>>> {
    let eff: Option<String> = conn
        .query_row(
            "SELECT effective_from FROM billing_price_versions
             WHERE EXISTS (SELECT 1 FROM clients WHERE clients.uuid = billing_price_versions.client)
             ORDER BY effective_from ASC, id ASC LIMIT 1",
            [],
            |r| r.get(0),
        )
        .optional()?;
    Ok(eff.map(|s| parse_db_time(Some(s)).with_timezone(&beijing_offset())))
}

fn entry_matches_types(
    entry: &BillingEntry,
    category: &str,
    type_set: &HashSet<String>,
    voided_ids: &HashSet<u64>,
) -> bool {
    if type_set.is_empty() {
        return true;
    }
    if type_set.contains(category) || type_set.contains(&entry.entry_type) {
        return true;
    }
    if type_set.contains("voided") && voided_ids.contains(&entry.id) {
        return true;
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn query_calculated_entries(
    conn: &mut Connection,
    now: DateTime<Utc>,
    clients: &[String],
    types: &[String],
    native_currencies: &[String],
    from: &str,
    to: &str,
) -> Result<
    (
        Vec<CalculatedEntry>,
        HashMap<u64, HashMap<String, String>>,
        Option<DateTime<FixedOffset>>,
    ),
    BillingError,
> {
    {
        let tx = conn.transaction()?;
        ensure_accrued_through_tx(&tx, yesterday_in_beijing(now)).map_err(BillingError::Internal)?;
        tx.commit()?;
    }

    let mut sql = format!(
        "SELECT {ENTRY_COLUMNS} FROM billing_entries
         WHERE EXISTS (SELECT 1 FROM clients WHERE clients.uuid = billing_entries.client)"
    );
    let mut bound: Vec<String> = Vec::new();
    let mut empty_native = false;
    if !clients.is_empty() {
        let ph: Vec<String> = clients
            .iter()
            .enumerate()
            .map(|(i, _)| format!("?{}", bound.len() + i + 1))
            .collect();
        sql.push_str(&format!(" AND client IN ({})", ph.join(",")));
        bound.extend(clients.iter().cloned());
    }
    if !native_currencies.is_empty() {
        let canonical = canonical_native_currencies(native_currencies);
        if canonical.is_empty() {
            empty_native = true;
            sql.push_str(" AND 1 = 0");
        } else {
            let ph: Vec<String> = canonical
                .iter()
                .enumerate()
                .map(|(i, _)| format!("?{}", bound.len() + i + 1))
                .collect();
            sql.push_str(&format!(" AND original_currency IN ({})", ph.join(",")));
            bound.extend(canonical);
        }
    }
    if !from.is_empty() {
        bound.push(from.to_string());
        sql.push_str(&format!(" AND day >= ?{}", bound.len()));
    }
    if !to.is_empty() {
        bound.push(to.to_string());
        sql.push_str(&format!(" AND day <= ?{}", bound.len()));
    }
    sql.push_str(" ORDER BY occurred_at ASC, id ASC");

    let mut stored: Vec<BillingEntry> = {
        let mut stmt = conn.prepare(&sql)?;
        let refs: Vec<&dyn rusqlite::ToSql> =
            bound.iter().map(|s| s as &dyn rusqlite::ToSql).collect();
        let rows = stmt.query_map(refs.as_slice(), scan_billing_entry)?;
        let mut list = Vec::new();
        for r in rows {
            list.push(r?);
        }
        list
    };

    let current = current_day_accruals_conn(conn, now).map_err(BillingError::Internal)?;
    let client_set = string_set(clients);
    let native_set = string_set(&canonical_native_currencies(native_currencies));
    for entry in current {
        if !client_set.is_empty() && !client_set.contains(&entry.client) {
            continue;
        }
        if !native_currencies.is_empty() {
            if empty_native || native_set.is_empty() {
                continue;
            }
            let (norm, ok) = normalize_currency(&entry.original_currency);
            let cmp = if ok { norm } else { entry.original_currency.clone() };
            if !native_set.contains(&cmp) {
                continue;
            }
        }
        if !from.is_empty() && entry.day.as_str() < from {
            continue;
        }
        if !to.is_empty() && entry.day.as_str() > to {
            continue;
        }
        stored.push(entry);
    }

    let mut original_types = HashMap::new();
    for e in &stored {
        if e.id > 0 {
            original_types.insert(e.id, e.entry_type.clone());
        }
    }
    let type_set = string_set(types);
    let voided_ids = reversed_original_ids(conn, clients)?;
    let mut calculated = Vec::with_capacity(stored.len());
    let mut snap_ids = HashSet::new();
    for entry in stored {
        let mut category = entry.entry_type.clone();
        if entry.entry_type == ENTRY_TYPE_REVERSAL {
            if let Some(orig_id) = entry.reversal_of {
                if let Some(orig_type) = original_types.get(&orig_id) {
                    category = orig_type.clone();
                }
            }
        }
        if !entry_matches_types(&entry, &category, &type_set, &voided_ids) {
            continue;
        }
        if let Some(sid) = entry.fx_snapshot_id {
            snap_ids.insert(sid);
        }
        calculated.push(CalculatedEntry { entry, category });
    }
    let ids_vec: Vec<u64> = snap_ids.into_iter().collect();
    let snapshots = load_fx_snapshots_by_ids(conn, &ids_vec)?;
    let cov = coverage_start(conn)?;
    Ok((calculated, snapshots, cov))
}

fn get_overview_conn(
    conn: &mut Connection,
    currency: &str,
    now: DateTime<Utc>,
) -> Result<BillingOverview, BillingError> {
    let (entries, mut snapshots, coverage) =
        query_calculated_entries(conn, now, &[], &[], &[], "", "")?;
    let latest_snap = latest_fx_snapshot_row(conn)?;
    let fx = fx_status(latest_snap.as_ref(), now);
    let versions = list_billable_versions(conn, &[], &[])?;
    let meta = load_client_billing_meta(conn, &[])?;

    let local_now = now.with_timezone(&beijing_offset());
    let today_key = beijing_day(now).format("%Y-%m-%d").to_string();
    let month_key = today_key[..7].to_string();
    let year_key = today_key[..4].to_string();

    let mut month_totals: BTreeMap<String, AmountAccumulator> = BTreeMap::new();
    for m in 1..=12u32 {
        month_totals.insert(
            format!("{:04}-{:02}", local_now.year(), m),
            AmountAccumulator::default(),
        );
    }

    let version_snaps = load_version_fx_snapshots(conn, &versions)?;
    for (id, r) in version_snaps {
        snapshots.insert(id, r);
    }

    let mut today = AmountAccumulator::default();
    let mut month = AmountAccumulator::default();
    let mut year = AmountAccumulator::default();
    let mut pending_fx_entries = 0i64;

    for item in &entries {
        if item.category == ENTRY_TYPE_BASE_ACCRUAL {
            continue;
        }
        let Some(amount) = converted_entry_amount(&item.entry, currency, &snapshots) else {
            pending_fx_entries += 1;
            continue;
        };
        if item.entry.day == today_key {
            today.add_category(&item.category, amount);
        }
        if item.entry.day.starts_with(&month_key) {
            month.add_category(&item.category, amount);
        }
        if item.entry.day.starts_with(&year_key) {
            year.add_category(&item.category, amount);
        }
        if item.entry.day.len() >= 7 {
            if let Some(acc) = month_totals.get_mut(&item.entry.day[..7]) {
                acc.add_category(&item.category, amount);
            }
        }
    }

    let day_start = beijing_day(now).with_timezone(&Utc);
    let day_end = (beijing_day(now) + ChronoDuration::days(1)).with_timezone(&Utc);
    for v in &versions {
        if !version_active_on_day(v, day_start, day_end) {
            continue;
        }
        let (daily, _, _) = cycle_average_micros(v).map_err(BillingError::Internal)?;
        if let Some(amount) = convert_locked_micros(daily, v, currency, &snapshots) {
            today.add_category(ENTRY_TYPE_BASE_ACCRUAL, amount);
        }
    }

    let mut from = earliest_effective(&versions, now);
    if let Some(cov) = coverage {
        let cov_utc = cov.with_timezone(&Utc);
        if cov_utc < from {
            from = cov_utc;
        }
    }
    let horizon = committed_horizon(now, &[local_now.year()], &versions);
    let cycles = walk_committed_cycles(&versions, &meta, currency, &snapshots, from, horizon)
        .map_err(BillingError::Internal)?;
    for cycle in cycles {
        let local = cycle.start.with_timezone(&beijing_offset());
        let ym = local.format("%Y-%m").to_string();
        let y = local.format("%Y").to_string();
        if y == year_key {
            year.add_category(ENTRY_TYPE_BASE_ACCRUAL, cycle.amount);
        }
        if ym == month_key {
            month.add_category(ENTRY_TYPE_BASE_ACCRUAL, cycle.amount);
        }
        if let Some(acc) = month_totals.get_mut(&ym) {
            acc.add_category(ENTRY_TYPE_BASE_ACCRUAL, cycle.amount);
        }
    }

    let monthly_trend: Vec<PeriodAmount> = month_totals
        .into_iter()
        .map(|(k, acc)| acc.period_row(k))
        .collect();

    let (remaining, expiring) = remaining_value_summary(conn, currency, now)?;

    Ok(BillingOverview {
        currency: currency.to_string(),
        timezone: "Asia/Shanghai".to_string(),
        coverage_start: coverage,
        fx,
        summary: OverviewSummary {
            today: today.formatted(),
            month: month.formatted(),
            year: year.formatted(),
            remaining_value: format_amount_micros(remaining),
            expiring_within_30_days: expiring,
        },
        monthly_trend,
        pending_fx_entries,
        month_composition: month.composition(),
    })
}

struct ServerClientMeta {
    uuid: String,
    name: String,
    region: String,
    region_override: String,
    group: String,
    tags: String,
    weight: i32,
    created_at: DateTime<Utc>,
    expiry_timezone: String,
}

fn billing_display_region(c: &ServerClientMeta) -> String {
    let ov = c.region_override.trim();
    if !ov.is_empty() {
        ov.to_string()
    } else {
        c.region.clone()
    }
}

fn region_key(region: &str) -> String {
    let val = region.trim();
    if val.is_empty() {
        return "UN".to_string();
    }
    let bytes = val.as_bytes();
    if bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1].is_ascii_alphabetic() {
        return val.to_ascii_uppercase();
    }
    let chars: Vec<char> = val.chars().collect();
    if chars.len() != 2 {
        return "UN".to_string();
    }
    let c0 = chars[0] as u32;
    let c1 = chars[1] as u32;
    if !(0x1F1E6..=0x1F1FF).contains(&c0) || !(0x1F1E6..=0x1F1FF).contains(&c1) {
        return "UN".to_string();
    }
    let b0 = (b'A' + (c0 - 0x1F1E6) as u8) as char;
    let b1 = (b'A' + (c1 - 0x1F1E6) as u8) as char;
    format!("{b0}{b1}")
}

fn server_matches_search(
    needle: &str,
    name: &str,
    region: &str,
    group: &str,
    tags: &str,
    client: &str,
) -> bool {
    let haystack = format!(
        "{name} {region} {} {group} {} {client}",
        region_key(region),
        tags.replace(';', " ")
    )
    .to_lowercase();
    haystack.contains(needle)
}

fn finite_remaining_days(expired_at: Option<DateTime<Utc>>, now: DateTime<Utc>) -> Option<i32> {
    let exp = expired_at?;
    if expiry::is_long_term(Some(exp)) {
        return None;
    }
    Some(expiry::remaining_days_ceil(exp, now))
}

fn converted_forecast(
    amount: i64,
    from: &str,
    to: &str,
    rates: &HashMap<String, String>,
) -> Option<String> {
    if from == to {
        return Some(format_amount_micros(amount));
    }
    convert_micros(amount, from, to, rates)
        .ok()
        .map(format_amount_micros)
}

fn converted_locked_forecast(
    amount: i64,
    version: &BillingPriceVersion,
    to: &str,
    snapshots: &HashMap<u64, HashMap<String, String>>,
) -> Option<String> {
    convert_locked_micros(amount, version, to, snapshots).map(format_amount_micros)
}

fn remaining_value(
    version: &BillingPriceVersion,
    currency: &str,
    rates: &HashMap<String, String>,
    now: DateTime<Utc>,
) -> (Option<String>, Option<i32>) {
    let Some(exp) = version.expired_at else {
        return (None, None);
    };
    if version.price_micros <= 0 || version.billing_cycle_days <= 0 {
        return (None, None);
    }
    if expiry::is_long_term(Some(exp)) {
        return (None, None);
    }
    if exp <= now {
        return (Some("0.000000".to_string()), Some(0));
    }
    let days = expiry::remaining_days_ceil(exp, now);
    let rem_ns = duration_nanos_u128(now, exp);
    let cycle_ns = (version.billing_cycle_days as u128) * 86_400_000_000_000u128;
    match multiply_ratio_u128(version.price_micros, rem_ns, cycle_ns) {
        Ok(amount) => (
            converted_forecast(amount, &version.currency, currency, rates),
            Some(days),
        ),
        Err(_) => (None, Some(days)),
    }
}

fn remaining_value_summary(
    conn: &Connection,
    currency: &str,
    now: DateTime<Utc>,
) -> Result<(i64, i32), BillingError> {
    let rates = match latest_fx_snapshot_row(conn)? {
        Some(snap) => parse_rates_json(&snap.rates_json).unwrap_or_default(),
        None => HashMap::new(),
    };
    let versions = load_open_price_versions(conn)?;
    let mut stmt = conn.prepare("SELECT uuid FROM clients")?;
    let live: HashSet<String> = stmt
        .query_map([], |r| r.get::<_, String>(0))?
        .collect::<rusqlite::Result<_>>()?;
    let mut total = 0i64;
    let mut expiring = 0i32;
    let deadline = now + ChronoDuration::days(30);
    for v in &versions {
        if !live.contains(&v.client) {
            continue;
        }
        let (val, _) = remaining_value(v, currency, &rates, now);
        if let Some(s) = val {
            if let Ok(amt) = parse_amount_micros(&s) {
                total += amt;
            }
        }
        let days = finite_remaining_days(v.expired_at, now);
        if days.is_some() {
            if let Some(exp) = v.expired_at {
                if exp > now && exp <= deadline {
                    expiring += 1;
                }
            }
        }
    }
    Ok((total, expiring))
}

fn get_servers_conn(
    conn: &mut Connection,
    query: &ServerQuery,
) -> Result<ServerPage, BillingError> {
    let now = query.now.unwrap_or_else(Utc::now);
    let currency = &query.currency;
    let (page, page_size) = normalize_page(query.page, query.page_size);

    let (entries, snapshots, _) = query_calculated_entries(conn, now, &[], &[], &[], "", "")?;
    let month_key = beijing_day(now).format("%Y-%m").to_string();
    let mut monthly: HashMap<String, AmountAccumulator> = HashMap::new();
    for item in &entries {
        if item.category == ENTRY_TYPE_BASE_ACCRUAL || !item.entry.day.starts_with(&month_key) {
            continue;
        }
        let Some(amount) = converted_entry_amount(&item.entry, currency, &snapshots) else {
            continue;
        };
        monthly
            .entry(item.entry.client.clone())
            .or_default()
            .add_category(&item.category, amount);
    }

    let versions = load_open_price_versions(conn)?;
    let client_by_id: HashMap<String, ServerClientMeta> = {
        let mut stmt = conn.prepare(
            "SELECT uuid, name, region, region_override, \"group\", tags, weight, created_at, expiry_timezone FROM clients",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(ServerClientMeta {
                uuid: r.get(0)?,
                name: r.get::<_, Option<String>>(1)?.unwrap_or_default(),
                region: r.get::<_, Option<String>>(2)?.unwrap_or_default(),
                region_override: r.get::<_, Option<String>>(3)?.unwrap_or_default(),
                group: r.get::<_, Option<String>>(4)?.unwrap_or_default(),
                tags: r.get::<_, Option<String>>(5)?.unwrap_or_default(),
                weight: r.get::<_, Option<i32>>(6)?.unwrap_or(0),
                created_at: parse_db_time(r.get(7)?),
                expiry_timezone: r.get::<_, Option<String>>(8)?.unwrap_or_default(),
            })
        })?;
        let mut map = HashMap::new();
        for r in rows {
            let c = r?;
            map.insert(c.uuid.clone(), c);
        }
        map
    };

    let latest_rates = match latest_fx_snapshot_row(conn)? {
        Some(snap) => parse_rates_json(&snap.rates_json).unwrap_or_default(),
        None => HashMap::new(),
    };
    let billable = list_billable_versions(conn, &[], &[])?;
    let meta = load_client_billing_meta(conn, &[])?;
    let from = earliest_effective(&billable, now);
    let locked_rates = load_version_fx_snapshots(conn, &billable)?;
    let cycles = walk_committed_cycles(
        &billable,
        &meta,
        currency,
        &locked_rates,
        from,
        committed_horizon(now, &[], &billable),
    )
    .map_err(BillingError::Internal)?;
    let mut committed_month: HashMap<String, i64> = HashMap::new();
    for cycle in cycles {
        if cycle
            .start
            .with_timezone(&beijing_offset())
            .format("%Y-%m")
            .to_string()
            == month_key
        {
            *committed_month.entry(cycle.client).or_insert(0) += cycle.amount;
        }
    }

    let native_set = string_set(&canonical_native_currencies(&query.native_currencies));
    let region_set = string_set(&query.regions);
    let group_set = string_set(&query.groups);
    let search = query.search.trim().to_lowercase();

    let mut rows = Vec::with_capacity(versions.len());
    for v in versions {
        let Some(client) = client_by_id.get(&v.client) else {
            continue;
        };
        let client_name = client.name.clone();
        let region = billing_display_region(client);
        let group = client.group.clone();
        let tags = client.tags.as_str();

        if !query.native_currencies.is_empty() {
            if native_set.is_empty() {
                continue;
            }
            let (canon, ok) = normalize_currency(&v.currency);
            let cmp = if ok { canon } else { v.currency.clone() };
            if !native_set.contains(&cmp) {
                continue;
            }
        }
        if !region_set.is_empty() && !region_set.contains(&region_key(&region)) {
            continue;
        }
        if !group_set.is_empty() {
            let g_val = if group.trim().is_empty() {
                "__none__"
            } else {
                group.trim()
            };
            if !group_set.contains(g_val) {
                continue;
            }
        }
        if !search.is_empty()
            && !server_matches_search(&search, &client_name, &region, &group, tags, &v.client)
        {
            continue;
        }
        if query.expiry_days > 0 {
            let deadline = now + ChronoDuration::days(query.expiry_days as i64);
            match v.expired_at {
                None => continue,
                Some(exp) if exp < now || exp > deadline => continue,
                _ => {}
            }
        }

        let expiry_tz = if client.expiry_timezone.trim().is_empty() {
            expiry::DEFAULT_TIMEZONE.to_string()
        } else {
            client.expiry_timezone.clone()
        };
        let billing_status = if v.price_micros == -MICROS_PER_UNIT {
            "free"
        } else if v.price_micros <= 0 {
            "unconfigured"
        } else if v.billing_cycle_days == -1 {
            "one_time"
        } else {
            "recurring"
        };
        let (extra, other, one_time) = monthly
            .get(&v.client)
            .map(|t| (t.extra, t.other, t.one_time))
            .unwrap_or((0, 0, 0));
        let base = committed_month.get(&v.client).copied().unwrap_or(0);
        let remaining_days = finite_remaining_days(v.expired_at, now);

        let (daily_avg, monthly_avg, yearly_avg, rem_val) =
            if billing_status == "recurring" && v.currency_valid {
                let (d_nat, m_nat, y_nat) =
                    cycle_average_micros(&v).map_err(BillingError::Internal)?;
                let (rv, _) = remaining_value(&v, currency, &latest_rates, now);
                (
                    converted_locked_forecast(d_nat, &v, currency, &locked_rates),
                    converted_locked_forecast(m_nat, &v, currency, &locked_rates),
                    converted_locked_forecast(y_nat, &v, currency, &locked_rates),
                    rv,
                )
            } else {
                (None, None, None, None)
            };

        rows.push(BillingServerRow {
            client: v.client,
            name: client_name,
            region,
            group,
            original_amount: format_amount_micros(v.price_micros),
            original_currency: v.currency,
            currency_valid: v.currency_valid,
            billing_cycle_days: v.billing_cycle_days,
            billing_status: billing_status.to_string(),
            daily_average: daily_avg,
            monthly_average: monthly_avg,
            yearly_average: yearly_avg,
            month_base: format_amount_micros(base),
            month_extra: format_amount_micros(extra + other + one_time),
            month_total: format_amount_micros(base + extra + other + one_time),
            expired_at: v.expired_at,
            expiry_timezone: expiry_tz,
            remaining_days,
            remaining_value: rem_val,
        });
    }

    rows.sort_by(|a, b| {
        let ca = client_by_id.get(&a.client);
        let cb = client_by_id.get(&b.client);
        match (ca, cb) {
            (Some(ca), Some(cb)) => ca
                .weight
                .cmp(&cb.weight)
                .then_with(|| ca.created_at.cmp(&cb.created_at))
                .then_with(|| ca.uuid.cmp(&cb.uuid)),
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (None, None) => a.name.cmp(&b.name).then_with(|| a.client.cmp(&b.client)),
        }
    });

    let total = rows.len();
    let (start, end) = page_bounds(total, page, page_size);
    Ok(ServerPage {
        currency: currency.to_string(),
        items: rows[start..end].to_vec(),
        page: page_info(total, page, page_size),
    })
}

fn normalize_monthly_months(query: &mut PeriodQuery, now: DateTime<Utc>) -> Result<(), BillingError> {
    if query.months.is_empty() {
        query.months = vec![beijing_day(now).format("%Y-%m").to_string()];
    }
    let mut normalized = Vec::with_capacity(query.months.len());
    let mut seen = HashSet::new();
    let mut years = Vec::new();
    let mut year_seen = HashSet::new();
    for m in &query.months {
        let parts: Vec<&str> = m.split('-').collect();
        if parts.len() != 2 || parts[0].len() != 4 || parts[1].len() != 2 {
            return Err(invalid_input("months contains an invalid month"));
        }
        let y: i32 = parts[0]
            .parse()
            .map_err(|_| invalid_input("months contains an invalid month"))?;
        let mo: u32 = parts[1]
            .parse()
            .map_err(|_| invalid_input("months contains an invalid month"))?;
        if !(1..=12).contains(&mo) || NaiveDate::from_ymd_opt(y, mo, 1).is_none() {
            return Err(invalid_input("months contains an invalid month"));
        }
        let key = format!("{y:04}-{mo:02}");
        if seen.insert(key.clone()) {
            normalized.push(key);
        }
        if year_seen.insert(y) {
            years.push(y);
        }
    }
    query.months = normalized;
    query.years = years;
    Ok(())
}

fn period_ends_before_coverage(
    key: &str,
    monthly: bool,
    coverage: DateTime<FixedOffset>,
) -> bool {
    if monthly {
        let Some((ys, ms)) = key.split_once('-') else {
            return false;
        };
        let (Ok(y), Ok(m)) = (ys.parse::<i32>(), ms.parse::<u32>()) else {
            return false;
        };
        let (ny, nm) = if m == 12 { (y + 1, 1) } else { (y, m + 1) };
        let end = beijing_midnight_ymd(ny, nm, 1);
        end <= coverage
    } else {
        let Ok(y) = key.parse::<i32>() else {
            return false;
        };
        let end = beijing_midnight_ymd(y + 1, 1, 1);
        end <= coverage
    }
}

fn period_is_current(key: &str, monthly: bool, now: DateTime<Utc>) -> bool {
    let cur = if monthly {
        beijing_day(now).format("%Y-%m").to_string()
    } else {
        beijing_day(now).format("%Y").to_string()
    };
    key == cur
}

fn period_is_future(key: &str, monthly: bool, now: DateTime<Utc>) -> bool {
    let cur = if monthly {
        beijing_day(now).format("%Y-%m").to_string()
    } else {
        beijing_day(now).format("%Y").to_string()
    };
    key > cur.as_str()
}

fn get_periods_conn(
    conn: &mut Connection,
    query: &PeriodQuery,
    monthly: bool,
) -> Result<PeriodPage, BillingError> {
    let now = query.now.unwrap_or_else(Utc::now);
    let currency = &query.currency;
    let (page, page_size) = normalize_page(query.page, query.page_size);

    let (entries, snapshots, coverage) = query_calculated_entries(
        conn,
        now,
        &query.clients,
        &query.types,
        &query.native_currencies,
        "",
        "",
    )?;
    let year_set = int_set(&query.years);
    let month_set = string_set(&query.months);
    let mut available_set: HashSet<i32> = HashSet::new();
    let mut periods: HashMap<String, AmountAccumulator> = HashMap::new();
    let mut servers: HashMap<String, HashSet<String>> = HashMap::new();

    let type_set = string_set(&query.types);
    let include_base = type_set.is_empty() || type_set.contains(ENTRY_TYPE_BASE_ACCRUAL);

    for item in &entries {
        if item.category == ENTRY_TYPE_BASE_ACCRUAL || item.entry.day.len() < 4 {
            continue;
        }
        let year = item.entry.day[..4].parse::<i32>().unwrap_or(0);
        available_set.insert(year);
        if !year_set.is_empty() && !year_set.contains(&year) {
            continue;
        }
        let period = if monthly && item.entry.day.len() >= 7 {
            item.entry.day[..7].to_string()
        } else {
            item.entry.day[..4].to_string()
        };
        if monthly && !month_set.contains(&period) {
            continue;
        }
        let acc = periods.entry(period.clone()).or_default();
        let srv = servers.entry(period).or_default();
        if let Some(amount) = converted_entry_amount(&item.entry, currency, &snapshots) {
            acc.add_category(&item.category, amount);
            srv.insert(item.entry.client.clone());
        }
    }

    if include_base {
        let versions = list_billable_versions(conn, &query.clients, &query.native_currencies)?;
        let meta = load_client_billing_meta(conn, &query.clients)?;
        let mut from = earliest_effective(&versions, now);
        if let Some(cov) = coverage {
            let cov_utc = cov.with_timezone(&Utc);
            if cov_utc < from {
                from = cov_utc;
            }
        }
        let locked_rates = load_version_fx_snapshots(conn, &versions)?;
        let horizon = committed_horizon(now, &query.years, &versions);
        let cycles = walk_committed_cycles(&versions, &meta, currency, &locked_rates, from, horizon)
            .map_err(BillingError::Internal)?;
        for cycle in cycles {
            let local = cycle.start.with_timezone(&beijing_offset());
            let y = local.year();
            available_set.insert(y);
            if !year_set.is_empty() && !year_set.contains(&y) {
                continue;
            }
            let key = if monthly {
                let k = local.format("%Y-%m").to_string();
                if !month_set.is_empty() && !month_set.contains(&k) {
                    continue;
                }
                k
            } else {
                local.format("%Y").to_string()
            };
            periods
                .entry(key.clone())
                .or_default()
                .add_category(ENTRY_TYPE_BASE_ACCRUAL, cycle.amount);
            servers.entry(key).or_default().insert(cycle.client);
        }
    }

    if monthly {
        for key in &query.months {
            periods.entry(key.clone()).or_default();
            servers.entry(key.clone()).or_default();
        }
    }

    let mut keys: Vec<String> = periods.keys().cloned().collect();
    keys.sort_by(|a, b| b.cmp(a));

    let mut rows = Vec::with_capacity(keys.len());
    let mut summary = AmountAccumulator::default();
    let mut complete_periods = 0i64;
    let mut complete_period_total = 0i64;
    for key in &keys {
        let acc = periods[key];
        let srv_count = servers.get(key).map(HashSet::len).unwrap_or(0);
        let mut row = acc.period_row(key.clone());
        row.server_count = srv_count;
        let empty = acc.total == 0 && srv_count == 0;
        let status = if empty {
            if let Some(cov) = coverage {
                let _ = period_ends_before_coverage(key, monthly, cov);
            }
            "no_record"
        } else if period_is_future(key, monthly, now) {
            "projected"
        } else if period_is_current(key, monthly, now) {
            "in_progress"
        } else {
            "settled"
        };
        row.status = status.to_string();
        complete_periods += 1;
        complete_period_total += acc.total;
        if status != "no_record" {
            summary.add_acc(acc);
        }
        rows.push(row);
    }

    if !monthly {
        let totals_by_year: HashMap<i32, i64> = rows
            .iter()
            .filter_map(|r| {
                let y = r.period.parse::<i32>().ok()?;
                let amt = parse_amount_micros(&r.total).ok()?;
                Some((y, amt))
            })
            .collect();
        for row in &mut rows {
            if let (Ok(cur_year), Ok(cur_amt)) =
                (row.period.parse::<i32>(), parse_amount_micros(&row.total))
            {
                if let Some(&prev_amt) = totals_by_year.get(&(cur_year - 1)) {
                    if prev_amt != 0 {
                        let pct = ((cur_amt - prev_amt) as f64 / (prev_amt as f64)) * 100.0;
                        row.year_over_year = Some(format!("{pct:.1}"));
                    }
                }
            }
        }
    }

    let mut available: Vec<i32> = available_set.into_iter().collect();
    available.sort_by(|a, b| b.cmp(a));

    let total = rows.len();
    let (start, end) = page_bounds(total, page, page_size);
    let mut result = PeriodPage {
        currency: currency.to_string(),
        coverage_start: coverage,
        items: rows[start..end].to_vec(),
        summary: summary.formatted(),
        monthly_average: String::new(),
        yearly_average: String::new(),
        available_years: available,
        page: page_info(total, page, page_size),
    };
    if complete_periods > 0 {
        let avg = format_amount_micros(complete_period_total / complete_periods);
        if monthly {
            result.monthly_average = avg;
        } else {
            result.yearly_average = avg;
        }
    }
    Ok(result)
}

fn entry_base_grain(from: &str, to: &str, client: &str) -> &'static str {
    if !client.is_empty() {
        return "month";
    }
    if from.len() >= 7 && to.len() >= 7 && from[..7] == to[..7] {
        return "month";
    }
    "year"
}

fn years_from_entry_range(from: &str, to: &str, now: DateTime<Utc>) -> Vec<i32> {
    let mut seen = HashSet::new();
    for val in [from, to] {
        if val.len() >= 4 {
            if let Ok(y) = val[..4].parse::<i32>() {
                seen.insert(y);
            }
        }
    }
    if seen.is_empty() {
        return vec![beijing_day(now).year()];
    }
    let mut years: Vec<i32> = seen.into_iter().collect();
    years.sort();
    years
}

struct CommittedBaseBucket {
    client: String,
    client_name: String,
    original_currency: String,
    day: String,
    occurred_at: DateTime<Utc>,
    native: i64,
    converted: i64,
}

fn committed_base_entry_rows(
    conn: &Connection,
    query: &EntryQuery,
    currency: &str,
    coverage: Option<DateTime<FixedOffset>>,
) -> Result<Vec<BillingEntryRow>, BillingError> {
    let now = query.now.unwrap_or_else(Utc::now);
    let clients = if query.client.is_empty() {
        Vec::new()
    } else {
        vec![query.client.clone()]
    };
    let versions = list_billable_versions(conn, &clients, &[])?;
    let meta = load_client_billing_meta(conn, &clients)?;
    let mut from = earliest_effective(&versions, now);
    if let Some(cov) = coverage {
        let cov_utc = cov.with_timezone(&Utc);
        if cov_utc < from {
            from = cov_utc;
        }
    }
    let locked_rates = load_version_fx_snapshots(conn, &versions)?;
    let years = years_from_entry_range(&query.from, &query.to, now);
    let horizon = committed_horizon(now, &years, &versions);
    let cycles = walk_committed_cycles(&versions, &meta, currency, &locked_rates, from, horizon)
        .map_err(BillingError::Internal)?;

    let grain = entry_base_grain(&query.from, &query.to, &query.client);
    let mut buckets: HashMap<String, CommittedBaseBucket> = HashMap::new();
    for cycle in cycles {
        let local = beijing_day(cycle.start);
        let day = local.format("%Y-%m-%d").to_string();
        if !query.from.is_empty() && day < query.from {
            continue;
        }
        if !query.to.is_empty() && day > query.to {
            continue;
        }
        let (period, bucket_day) = if grain == "month" {
            let ym = local.format("%Y-%m").to_string();
            (ym.clone(), format!("{ym}-01"))
        } else {
            let y = local.format("%Y").to_string();
            (y.clone(), format!("{y}-01-01"))
        };
        let key = format!("{}|{period}", cycle.client);
        let local_utc = local.with_timezone(&Utc);
        let bucket = buckets
            .entry(key)
            .or_insert_with(|| CommittedBaseBucket {
                client: cycle.client.clone(),
                client_name: cycle.version.client_name.clone(),
                original_currency: cycle.version.currency.clone(),
                day: bucket_day,
                occurred_at: local_utc,
                native: 0,
                converted: 0,
            });
        bucket.native += cycle.native_amount;
        bucket.converted += cycle.amount;
        if local_utc > bucket.occurred_at {
            bucket.occurred_at = local_utc;
            bucket.client_name = cycle.version.client_name.clone();
            bucket.original_currency = cycle.version.currency.clone();
        }
    }

    let rows = buckets
        .into_values()
        .map(|b| BillingEntryRow {
            id: 0,
            client: b.client,
            client_name: b.client_name,
            entry_type: ENTRY_TYPE_BASE_ACCRUAL.to_string(),
            category: ENTRY_TYPE_BASE_ACCRUAL.to_string(),
            day: b.day,
            occurred_at: b.occurred_at,
            original_amount: format_amount_micros(b.native),
            original_currency: b.original_currency,
            converted_amount: Some(format_amount_micros(b.converted)),
            converted_currency: currency.to_string(),
            pending_fx: false,
            reversal_of: None,
            note: String::new(),
            operator: String::new(),
            voidable: false,
            voided: false,
        })
        .collect();
    Ok(rows)
}

fn get_entries_conn(conn: &mut Connection, query: &EntryQuery) -> Result<EntryPage, BillingError> {
    let now = query.now.unwrap_or_else(Utc::now);
    let currency = &query.currency;
    let (page, page_size) = normalize_page(query.page, query.page_size);
    let clients = if query.client.is_empty() {
        Vec::new()
    } else {
        vec![query.client.clone()]
    };
    let (entries, snapshots, coverage) = query_calculated_entries(
        conn,
        now,
        &clients,
        &query.types,
        &[],
        &query.from,
        &query.to,
    )?;
    let voided_ids = reversed_original_ids(conn, &clients)?;
    let mut rows = Vec::with_capacity(entries.len());
    for item in entries {
        if item.entry.entry_type == ENTRY_TYPE_BASE_ACCRUAL {
            continue;
        }
        let converted = converted_entry_amount(&item.entry, currency, &snapshots)
            .map(format_amount_micros);
        let pending_fx = converted.is_none();
        let voided = voided_ids.contains(&item.entry.id);
        let voidable = item.entry.id > 0
            && item.entry.entry_type != ENTRY_TYPE_REVERSAL
            && !voided;
        rows.push(BillingEntryRow {
            id: item.entry.id,
            client: item.entry.client,
            client_name: item.entry.client_name,
            entry_type: item.entry.entry_type,
            category: item.category,
            day: item.entry.day,
            occurred_at: item.entry.occurred_at,
            original_amount: format_amount_micros(item.entry.original_amount_micros),
            original_currency: item.entry.original_currency,
            converted_amount: converted,
            converted_currency: currency.to_string(),
            pending_fx,
            reversal_of: item.entry.reversal_of,
            note: item.entry.note,
            operator: item.entry.operator,
            voidable,
            voided,
        });
    }

    let type_set = string_set(&query.types);
    if type_set.is_empty() || type_set.contains(ENTRY_TYPE_BASE_ACCRUAL) {
        let base_rows = committed_base_entry_rows(conn, query, currency, coverage)?;
        rows.extend(base_rows);
    }

    rows.sort_by(|a, b| {
        if a.occurred_at == b.occurred_at {
            if a.client == b.client {
                b.id.cmp(&a.id)
            } else {
                a.client.cmp(&b.client)
            }
        } else {
            b.occurred_at.cmp(&a.occurred_at)
        }
    });

    let names = load_client_names(conn, &clients)?;
    for row in &mut rows {
        if let Some(name) = names.get(&row.client) {
            row.client_name = name.clone();
        }
    }

    let needle = query.q.trim().to_lowercase();
    if !needle.is_empty() {
        rows.retain(|r| {
            r.client_name.to_lowercase().contains(&needle)
                || r.client.to_lowercase().contains(&needle)
        });
    }

    let total = rows.len();
    let (start, end) = page_bounds(total, page, page_size);
    Ok(EntryPage {
        currency: currency.to_string(),
        items: rows[start..end].to_vec(),
        page: page_info(total, page, page_size),
    })
}
