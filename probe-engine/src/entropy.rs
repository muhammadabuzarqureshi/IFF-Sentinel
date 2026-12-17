use crate::report::ResultStatus;
use std::collections::HashMap;

pub const MIN_ENTROPY_BITS: f64 = 80.0;

pub fn calculate_charset_size(s: &str) -> usize {
    let mut has_lower = false;
    let mut has_upper = false;
    let mut has_digit = false;
    let mut has_special = false;
    let mut is_hex_only = true;

    for c in s.chars() {
        if c.is_ascii_lowercase() {
            has_lower = true;
            if !('a'..='f').contains(&c) {
                is_hex_only = false;
            }
        } else if c.is_ascii_uppercase() {
            has_upper = true;
            if !('A'..='F').contains(&c) {
                is_hex_only = false;
            }
        } else if c.is_ascii_digit() {
            has_digit = true;
        } else {
            has_special = true;
            is_hex_only = false;
        }
    }

    if is_hex_only && (has_lower || has_upper) && has_digit && !has_special {
        return 16;
    }

    let mut size = 0;
    if has_lower {
        size += 26;
    }
    if has_upper {
        size += 26;
    }
    if has_digit {
        size += 10;
    }
    if has_special {
        size += 32;
    }
    if size == 0 {
        size = 1;
    }
    size
}

pub fn calculate_shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }

    let mut freq = HashMap::new();
    for c in s.chars() {
        *freq.entry(c).or_insert(0) += 1;
    }

    let len = s.chars().count() as f64;
    let mut entropy = 0.0;

    for &count in freq.values() {
        let p = count as f64 / len;
        entropy -= p * p.log2();
    }

    entropy
}

pub fn calculate_effective_entropy_bits(s: &str) -> f64 {
    let len = s.chars().count() as f64;
    if len == 0.0 {
        return 0.0;
    }

    let charset_size = calculate_charset_size(s) as f64;
    let bit_per_char = charset_size.log2();
    let max_theoretical = len * bit_per_char;
    let shannon_total = calculate_shannon_entropy(s) * len;

    // Effective entropy is the lower of theoretical charset capacity and actual Shannon distribution
    max_theoretical.min(shannon_total)
}

pub fn is_weak_pattern(s: &str) -> Option<&'static str> {
    if s.len() < 8 {
        return Some("Token is too short (< 8 characters)");
    }

    // Check for single repeated character
    let first = s.chars().next().unwrap();
    if s.chars().all(|c| c == first) {
        return Some("All identical repeated characters");
    }

    // Check for low unique character variance
    let unique_chars: std::collections::HashSet<_> = s.chars().collect();
    if unique_chars.len() < 4 && s.len() >= 10 {
        return Some("Extremely low unique character diversity (< 4 unique chars)");
    }

    // Check sequential ASCII sequences
    let bytes = s.as_bytes();
    let is_sequential = bytes.windows(2).all(|w| w[1] == w[0].wrapping_add(1));
    if is_sequential {
        return Some("Sequential ascending character pattern");
    }

    None
}

pub fn evaluate_token_entropy(token: &str) -> (ResultStatus, f64, String) {
    if token.is_empty() {
        return (ResultStatus::Error, 0.0, "Token value is empty".to_string());
    }

    if let Some(reason) = is_weak_pattern(token) {
        let bits = calculate_effective_entropy_bits(token);
        return (
            ResultStatus::Fail,
            bits,
            format!("Weak pattern detected: {} (Effective entropy: {:.1} bits)", reason, bits),
        );
    }

    let effective_bits = calculate_effective_entropy_bits(token);
    if effective_bits >= MIN_ENTROPY_BITS {
        (
            ResultStatus::Pass,
            effective_bits,
            format!(
                "Sufficient entropy: {:.1} bits (threshold: >= {:.1} bits)",
                effective_bits, MIN_ENTROPY_BITS
            ),
        )
    } else {
        (
            ResultStatus::Fail,
            effective_bits,
            format!(
                "Insufficient entropy: {:.1} bits (threshold: >= {:.1} bits)",
                effective_bits, MIN_ENTROPY_BITS
            ),
        )
    }
}
