//! What one step of a publish is charged: its cost and the markup on that cost.
//!
//! A publish with content is charged in two steps. The upload charges the storage of the
//! bytes it stored, and the publish charges the network fee. Each step carries the markup
//! on its own cost, and a quote is the sum of the same two calculations. So the markup
//! cannot be avoided by a quote that names fewer bytes than are uploaded, and a quote that
//! names the right ones is what the two steps add up to.

use rust_decimal::prelude::ToPrimitive;
use rust_decimal::Decimal;

use crate::{Error, Result};

/// A cost in micro-USD and the markup on it. Both are rounded up to the micro-USD.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Charge {
    /// What the step costs the operator.
    pub cost_usd_micros: i64,
    /// The service fee: the markup applied to the cost.
    pub service_usd_micros: i64,
}

impl Charge {
    /// The charge for a network fee, converted at micro-USD per ADA.
    pub fn network(lovelace: u64, ada_usd_micros: i64, margin_pct: Decimal) -> Result<Self> {
        Self::marked_up(priced(lovelace, ada_usd_micros, 1_000_000)?, margin_pct)
    }

    /// The charge for storing one file, priced at femto-USD per byte. `chargeable_bytes` is
    /// what [`chargeable_bytes`] left of the file.
    pub fn storage(
        chargeable_bytes: u64,
        ar_usd_per_byte_femto: i64,
        margin_pct: Decimal,
    ) -> Result<Self> {
        Self::marked_up(
            priced(chargeable_bytes, ar_usd_per_byte_femto, 1_000_000_000)?,
            margin_pct,
        )
    }

    fn marked_up(cost_usd_micros: i64, margin_pct: Decimal) -> Result<Self> {
        if margin_pct.is_sign_negative() {
            return Err(Error::Config("the margin must be non-negative".into()));
        }
        let service_usd_micros = Decimal::from(cost_usd_micros)
            .checked_mul(margin_pct)
            .and_then(|service| service.ceil().to_i64())
            .ok_or_else(|| Error::Config("the service fee overflows i64".into()))?;
        // Checked here, so that the total below cannot overflow.
        cost_usd_micros
            .checked_add(service_usd_micros)
            .ok_or_else(|| Error::Config("the charge overflows i64".into()))?;
        Ok(Self {
            cost_usd_micros,
            service_usd_micros,
        })
    }

    /// What the account is debited.
    #[must_use]
    pub fn total_usd_micros(&self) -> i64 {
        self.cost_usd_micros + self.service_usd_micros
    }
}

/// The bytes of a file that are charged: those beyond the free window, which every file has
/// for itself.
#[must_use]
pub fn chargeable_bytes(file_bytes: u64, free_storage_bytes: u64) -> u64 {
    file_bytes.saturating_sub(free_storage_bytes)
}

/// `units` at `price`, in micro-USD, rounded up. `scale` is how many of the price's smallest
/// units make a micro-USD.
fn priced(units: u64, price: i64, scale: i128) -> Result<i64> {
    if price < 0 {
        return Err(Error::Config(
            "FX snapshot prices must be non-negative".into(),
        ));
    }
    let product = i128::from(units) * i128::from(price);
    let micros = product / scale + i128::from(product % scale != 0);
    i64::try_from(micros).map_err(|_| Error::Config("micro-USD cost overflows i64".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cost_is_rounded_up_to_the_micro_usd() {
        let cost = |charge: Result<Charge>| charge.expect("charge").cost_usd_micros;
        // 2 ADA at $0.50, and one lovelace, which is half a micro-USD.
        assert_eq!(
            cost(Charge::network(2_000_000, 500_000, Decimal::ZERO)),
            1_000_000
        );
        assert_eq!(cost(Charge::network(1, 500_000, Decimal::ZERO)), 1);
        assert_eq!(cost(Charge::storage(1, 1, Decimal::ZERO)), 1);
        assert_eq!(
            cost(Charge::storage(2_000_000_000, 1, Decimal::ZERO)),
            2,
            "an exact multiple is not rounded"
        );
        assert_eq!(cost(Charge::storage(5_000, 0, Decimal::ZERO)), 0);
    }

    #[test]
    fn the_service_fee_is_the_markup_rounded_up() {
        let quarter = Decimal::new(25, 2);
        let charge = Charge::storage(1_000_001, 1_000_000_000, quarter).expect("charge");
        assert_eq!(charge.service_usd_micros, 250_001);
        assert_eq!(charge.total_usd_micros(), 1_250_002);

        let free = Charge::storage(0, 1_000_000_000, quarter).expect("charge");
        assert_eq!(free.total_usd_micros(), 0);
    }

    #[test]
    fn a_price_or_a_margin_that_makes_no_sense_is_refused() {
        assert!(Charge::storage(1, -1, Decimal::ZERO).is_err());
        assert!(Charge::network(1, 1, Decimal::new(-1, 2)).is_err());
        // The cost fits, the cost with its markup does not.
        assert!(Charge::storage(u64::MAX, 400_000_000, Decimal::ONE).is_err());
    }

    #[test]
    fn only_the_bytes_beyond_the_free_window_are_charged() {
        assert_eq!(chargeable_bytes(100, 100), 0);
        assert_eq!(chargeable_bytes(101, 100), 1);
        assert_eq!(chargeable_bytes(0, 100), 0);
    }
}
