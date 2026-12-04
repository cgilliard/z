//! The time: what it is now, and a time as the calendar and the clock
//! have it. All the times of the node are by the time of Greenwich, UTC,
//! whatever the time is where the node runs.

use std::time::{SystemTime, UNIX_EPOCH};

/// The time now, in milliseconds since the start of 1970: or nothing, if
/// the clock is before that.
pub fn now() -> u64 {
	let since = SystemTime::now().duration_since(UNIX_EPOCH);
	since.map_or(0, |since| since.as_millis() as u64)
}

/// A moment as the calendar and the clock have it, by the time of
/// Greenwich.
pub struct Moment {
	pub year: u64,
	pub month: u64,
	pub day: u64,
	pub hour: u64,
	pub minute: u64,
	pub second: u64,
	pub milli: u64,
}

impl Moment {
	/// The moment `millis` milliseconds after the start of 1970.
	pub fn of(millis: u64) -> Moment {
		let (seconds, milli) = (millis / 1000, millis % 1000);
		let (days, of_day) = (seconds / 86_400, seconds % 86_400);
		// Days to a date, by the calendar's cycle of four hundred years
		// (146,097 days), counted from the first of March so that the
		// day a leap year adds is the last of its year.
		let z = days + 719_468;
		let (era, day_of_era) = (z / 146_097, z % 146_097);
		let year_of_era =
			(day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
		let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
		let march_month = (5 * day_of_year + 2) / 153;
		let day = day_of_year - (153 * march_month + 2) / 5 + 1;
		let month = if march_month < 10 {
			march_month + 3
		} else {
			march_month - 9
		};
		let year = year_of_era + era * 400 + (month <= 2) as u64;
		Moment {
			year,
			month,
			day,
			hour: of_day / 3600,
			minute: of_day % 3600 / 60,
			second: of_day % 60,
			milli,
		}
	}

	/// What goes before a line: `[2026-10-17 19:49:31:471]`.
	pub fn header(&self) -> String {
		format!(
			"[{:04}-{:02}-{:02} {:02}:{:02}:{:02}:{:03}]",
			self.year, self.month, self.day, self.hour, self.minute, self.second, self.milli
		)
	}

	/// What goes into the name of a file put aside at this moment:
	/// `R_2026_10_17_19_49_31_471`, from the year to the millisecond, so
	/// that the names are in the order of the moments.
	pub fn rotated(&self) -> String {
		format!(
			"R_{:04}_{:02}_{:02}_{:02}_{:02}_{:02}_{:03}",
			self.year, self.month, self.day, self.hour, self.minute, self.second, self.milli
		)
	}

	/// The date and the time of day, to the second, as it is told of to
	/// one who reads it: `2026-10-17 19:49:31`.
	pub fn date_time(&self) -> String {
		format!(
			"{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
			self.year, self.month, self.day, self.hour, self.minute, self.second
		)
	}
}

#[cfg(test)]
mod test {
	use crate::time::{self, Moment};

	#[test]
	fn time_now() {
		// After the start of 2025, and not going back by much.
		let (first, second) = (time::now(), time::now());
		assert!(first > 1_735_689_600_000);
		assert!(second + 1000 > first);
	}

	#[test]
	fn time_moment() {
		let at = |millis: u64| {
			let m = Moment::of(millis);
			(m.year, m.month, m.day, m.hour, m.minute, m.second, m.milli)
		};
		const DAY: u64 = 86_400_000;
		assert_eq!(at(0), (1970, 1, 1, 0, 0, 0, 0));
		assert_eq!(at(DAY - 1), (1970, 1, 1, 23, 59, 59, 999));
		assert_eq!(at(DAY), (1970, 1, 2, 0, 0, 0, 0));
		assert_eq!(at(1_792_266_571_471), (2026, 10, 17, 19, 49, 31, 471));
		// The ends of months, and the day that a leap year adds: 2000
		// had one, as 2024 did, and 2100 has none.
		let date = |days: u64| {
			let m = Moment::of(days * DAY);
			(m.year, m.month, m.day)
		};
		assert_eq!(date(58), (1970, 2, 28));
		assert_eq!(date(59), (1970, 3, 1));
		assert_eq!(date(364), (1970, 12, 31));
		assert_eq!(date(365), (1971, 1, 1));
		assert_eq!(date(11_016), (2000, 2, 29));
		assert_eq!(date(11_017), (2000, 3, 1));
		assert_eq!(date(19_782), (2024, 2, 29));
		assert_eq!(date(19_783), (2024, 3, 1));
		assert_eq!(date(20_088), (2024, 12, 31));
		assert_eq!(date(47_540), (2100, 2, 28));
		assert_eq!(date(47_541), (2100, 3, 1));

		let m = Moment::of(1_792_266_571_471);
		assert_eq!(m.header(), "[2026-10-17 19:49:31:471]");
		assert_eq!(m.rotated(), "R_2026_10_17_19_49_31_471");
		assert_eq!(m.date_time(), "2026-10-17 19:49:31");
		// The names are in the order of the moments, from one year to
		// the next as within one.
		let before = Moment::of(1_798_761_599_999).rotated();
		let after = Moment::of(1_798_761_600_000).rotated();
		assert_eq!(before, "R_2026_12_31_23_59_59_999");
		assert_eq!(after, "R_2027_01_01_00_00_00_000");
		assert!(m.rotated() < before && before < after);
	}
}
