//! Random numbers straight from the operating system.

/// Fills a buffer. A system without randomness cannot run a password manager,
/// so failure is fatal.
pub(crate) fn fill(buffer: &mut [u8]) {
    getrandom::fill(buffer).expect("the operating system provides no randomness");
}

/// A number in `0..limit`, each equally likely.
pub(crate) fn below(limit: usize) -> usize {
    let limit = u32::try_from(limit).expect("choices fit in 32 bits");
    assert!(limit > 0, "nothing to choose from");
    // Values past the last full multiple of `limit` would favor small results.
    let usable = u32::MAX - u32::MAX % limit;
    loop {
        let mut bytes = [0; 4];
        fill(&mut bytes);
        let value = u32::from_le_bytes(bytes);
        if value < usable {
            return (value % limit) as usize;
        }
    }
}

pub(crate) fn choose<T: Copy>(items: &[T]) -> T {
    items[below(items.len())]
}

pub(crate) fn shuffle<T>(items: &mut [T]) {
    for end in (1..items.len()).rev() {
        items.swap(end, below(end + 1));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn below_is_even_and_in_range() {
        let mut counts = [0u32; 7];
        for _ in 0..70_000 {
            counts[below(7)] += 1;
        }
        // Chi-squared with 6 degrees of freedom exceeds 40 once in 2 million.
        let chi: f64 = counts
            .iter()
            .map(|n| (f64::from(*n) - 10_000.0).powi(2) / 10_000.0)
            .sum();
        assert!(chi < 40.0, "{counts:?}");
    }

    #[test]
    fn shuffle_keeps_the_items_and_moves_the_first() {
        let mut firsts = [0u32; 4];
        for _ in 0..4_000 {
            let mut items = [0usize, 1, 2, 3];
            shuffle(&mut items);
            firsts[items[0]] += 1;
            items.sort_unstable();
            assert_eq!(items, [0, 1, 2, 3]);
        }
        assert!(firsts.iter().all(|n| (800..1200).contains(n)), "{firsts:?}");
    }
}
