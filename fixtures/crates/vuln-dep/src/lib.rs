//! DELIBERATELY VULNERABLE: depends on a smallvec release with a known heap
//! overflow, and calls the affected function (harmlessly, with an honest
//! iterator, so the overflow itself is not triggered).
use smallvec::SmallVec;

pub fn prepend(items: &[u8]) -> Vec<u8> {
    let mut v: SmallVec<[u8; 8]> = SmallVec::from_slice(&[9]);
    v.insert_many(0, items.iter().copied());
    v.into_vec()
}

#[cfg(test)]
mod tests {
    #[test]
    fn prepends() {
        assert_eq!(super::prepend(&[1, 2]), [1, 2, 9]);
    }
}
