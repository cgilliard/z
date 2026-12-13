//! How numbers are written where a person reads them: with commas between
//! the thousands, and a time or a size in the unit nearest to it.

/// The units of time, each with its length in milliseconds, least first.
const AGE_UNITS: [(&str, u64); 4] = [
	("ms", 1),
	("sec", 1000),
	("min", 60 * 1000),
	("hr", 60 * 60 * 1000),
];

/// The units of size, each with its length in bytes, least first.
const SIZE_UNITS: [(&str, u64); 4] = [
	("B", 1),
	("KiB", 1024),
	("MiB", 1024 * 1024),
	("GiB", 1024 * 1024 * 1024),
];

/// `n` with a comma between each three digits: `3,600,000`.
pub fn commas(n: u64) -> String {
	let digits = n.to_string();
	let mut s = String::with_capacity(digits.len() + digits.len() / 3);
	for (i, digit) in digits.chars().enumerate() {
		if i > 0 && (digits.len() - i).is_multiple_of(3) {
			s.push(',');
		}
		s.push(digit);
	}
	s
}

/// `bytes` in hexadecimal, two digits to a byte: `0a1bff`.
pub fn hex(bytes: &[u8]) -> String {
	const DIGITS: &[u8; 16] = b"0123456789abcdef";
	let mut s = String::with_capacity(bytes.len() * 2);
	for byte in bytes {
		s.push(DIGITS[(byte >> 4) as usize] as char);
		s.push(DIGITS[(byte & 0x0f) as usize] as char);
	}
	s
}

/// `bytes` as text that is safe to show: as it reads, where it is
/// text, with a `?` for each character that would do something to a
/// terminal and show nothing. Those are the control characters, which
/// escape sequences are made of, and the marks that turn the direction
/// of the text after them. What a stranger says of a payment, or calls
/// itself, is shown to whoever runs the node, and is not to move the
/// cursor, write over lines that were shown before, or set the window's
/// title.
pub fn plain(bytes: &[u8]) -> String {
	let turns = |c: char| matches!(c, '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}');
	String::from_utf8_lossy(bytes)
		.chars()
		.map(|c| if c.is_control() || turns(c) { '?' } else { c })
		.collect()
}

/// Whether `bytes` are shown as they are ([`plain`]): there is nothing
/// in them that would do something to a terminal. What is to be shown
/// to another, and is not so, is not taken from whoever sends it, nor
/// made to be sent.
pub fn is_plain(bytes: &[u8]) -> bool {
	plain(bytes) == String::from_utf8_lossy(bytes)
}

/// A time of `millis` milliseconds in the greatest unit it fills, to two
/// places at most: `10 ms`, `30 sec`, `30 min`, `1 hr`, `1.12 hr`.
pub fn age(millis: u64) -> String {
	scaled(millis, &AGE_UNITS)
}

/// A size of `bytes` bytes in the greatest unit it fills, to two places at
/// most: `512 B`, `20 KiB`, `1 MiB`, `1.12 MiB`, `3.5 GiB`.
pub fn size(bytes: u64) -> String {
	scaled(bytes, &SIZE_UNITS)
}

/// `n` in the greatest of `units` it fills, rounded to hundredths of that
/// unit, without the zeros that would end it. `units` has the least first,
/// and the least is 1.
fn scaled(n: u64, units: &[(&str, u64)]) -> String {
	// Hundredths of a unit of `length` in `n`, to the nearest.
	let hundredths = |length: u64| (n as u128 * 100 + length as u128 / 2) / length as u128;
	let mut unit = units
		.iter()
		.rposition(|&(_, length)| n >= length)
		.unwrap_or(0);
	let mut count = hundredths(units[unit].1);
	// What rounds up to a whole one of the next unit is written in that
	// unit: `1 hr`, not `60 min`.
	if let Some(&(_, next)) = units.get(unit + 1)
		&& count * units[unit].1 as u128 >= next as u128 * 100
	{
		unit += 1;
		count = hundredths(next);
	}
	let name = units[unit].0;
	let whole = commas((count / 100) as u64);
	match count % 100 {
		0 => format!("{} {}", whole, name),
		part if part % 10 == 0 => format!("{}.{} {}", whole, part / 10, name),
		part => format!("{}.{:02} {}", whole, part, name),
	}
}

#[cfg(test)]
mod test {
	use crate::display::{age, commas, hex, is_plain, plain, size};

	#[test]
	fn display_plain() {
		assert_eq!(plain(b"for the bread"), "for the bread");
		assert_eq!(plain("caf\u{e9} \u{4e2d}".as_bytes()), "caf\u{e9} \u{4e2d}");
		// An escape sequence, a line taken back, a bell and a tab: none
		// comes to the terminal as it was sent.
		assert_eq!(plain(b"\x1b[2Jgone\r\n\x07\t\x7f"), "?[2Jgone?????");
		// The controls above them, and what turns the text about.
		assert_eq!(plain("a\u{9b}b\u{202e}c\u{2066}d".as_bytes()), "a?b?c?d");
		// What is no text is shown as none.
		assert_eq!(plain(&[0xff, b'a']), "\u{fffd}a");
		// And whether it is shown as it is.
		assert!(is_plain(b"for the bread") && is_plain(b"") && is_plain(&[0xff, b'a']));
		assert!(is_plain("caf\u{e9} \u{4e2d}".as_bytes()));
		assert!(!is_plain(b"\x1b[2J") && !is_plain(b"a\tb") && !is_plain(b"a\nb"));
		assert!(!is_plain("a\u{202e}b".as_bytes()));
	}

	#[test]
	fn display_commas() {
		assert_eq!(commas(0), "0");
		assert_eq!(commas(7), "7");
		assert_eq!(commas(999), "999");
		assert_eq!(commas(1000), "1,000");
		assert_eq!(commas(12_345), "12,345");
		assert_eq!(commas(123_456), "123,456");
		assert_eq!(commas(3_600_000), "3,600,000");
		assert_eq!(commas(u64::MAX), "18,446,744,073,709,551,615");
	}

	#[test]
	fn display_hex() {
		assert_eq!(hex(&[]), "");
		assert_eq!(hex(&[0x0a, 0x1b, 0xff, 0x00]), "0a1bff00");
		// Every byte, as the formatter of the language writes it.
		let all: Vec<u8> = (0..=255).collect();
		let expected: String = all.iter().map(|byte| format!("{:02x}", byte)).collect();
		assert_eq!(hex(&all), expected);
	}

	#[test]
	fn display_age() {
		assert_eq!(age(0), "0 ms");
		assert_eq!(age(10), "10 ms");
		assert_eq!(age(999), "999 ms");
		assert_eq!(age(1000), "1 sec");
		assert_eq!(age(1500), "1.5 sec");
		assert_eq!(age(1120), "1.12 sec");
		assert_eq!(age(30_000), "30 sec");
		assert_eq!(age(60_000), "1 min");
		assert_eq!(age(90_000), "1.5 min");
		assert_eq!(age(30 * 60_000), "30 min");
		assert_eq!(age(3_600_000), "1 hr");
		assert_eq!(age(4_032_000), "1.12 hr");
		assert_eq!(age(24 * 3_600_000), "24 hr");
		// There is no unit above the hour.
		assert_eq!(age(1000 * 3_600_000), "1,000 hr");
		assert_eq!(age(u64::MAX), "5,124,095,576,030.43 hr");
	}

	#[test]
	fn display_size() {
		assert_eq!(size(0), "0 B");
		assert_eq!(size(512), "512 B");
		assert_eq!(size(1023), "1,023 B");
		assert_eq!(size(1024), "1 KiB");
		assert_eq!(size(1536), "1.5 KiB");
		assert_eq!(size(20 * 1024), "20 KiB");
		assert_eq!(size(1_000_000), "976.56 KiB");
		assert_eq!(size(1_048_576), "1 MiB");
		assert_eq!(size(1_174_405), "1.12 MiB");
		assert_eq!(size(500 * 1_048_576), "500 MiB");
		assert_eq!(size(1_073_741_824), "1 GiB");
		assert_eq!(size(3_758_096_384), "3.5 GiB");
		// There is no unit above the gibibyte.
		assert_eq!(size(2048 * 1_073_741_824), "2,048 GiB");
	}

	#[test]
	fn display_rounds() {
		// To the nearest hundredth.
		assert_eq!(age(1004), "1 sec");
		assert_eq!(age(1005), "1.01 sec");
		assert_eq!(age(1094), "1.09 sec");
		// And into the next unit, where it comes to a whole one of it.
		assert_eq!(age(999), "999 ms");
		assert_eq!(age(59_994), "59.99 sec");
		assert_eq!(age(59_999), "1 min");
		assert_eq!(age(3_599_999), "1 hr");
		assert_eq!(size(1_048_575), "1 MiB");
		assert_eq!(size(1_073_741_823), "1 GiB");
	}
}
