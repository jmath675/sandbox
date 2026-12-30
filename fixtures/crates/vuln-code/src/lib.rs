//! DELIBERATELY VULNERABLE. Three classic mistakes for the scanners to find.
//! Never copy code from here.
use std::path::Path;
use std::process::Command;

/// Out-of-bounds read: trusts `index` without a check.
pub fn read_at(data: &[u8], index: usize) -> u8 {
    unsafe { *data.as_ptr().add(index) }
}

/// Command injection: `name` can contain shell syntax.
pub fn greet(name: &str) -> std::io::Result<Vec<u8>> {
    Ok(Command::new("sh").arg("-c").arg(format!("echo hello {name}")).output()?.stdout)
}

/// Path traversal: `name` can be "../../etc/passwd".
pub fn load(base: &Path, name: &str) -> std::io::Result<String> {
    std::fs::read_to_string(base.join(name))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Reads one byte past the end of a 4-byte buffer. An ordinary test run
    /// does not notice; Miri does.
    #[test]
    fn reads_out_of_bounds() {
        let data = vec![1u8, 2, 3, 4];
        std::hint::black_box(read_at(&data, 4));
    }

    #[test]
    #[cfg(not(miri))]
    fn injects() {
        assert_eq!(greet("x; echo injected").unwrap(), b"hello x\ninjected\n");
    }

    #[test]
    #[cfg(not(miri))]
    fn escapes_base() {
        assert!(load(Path::new("/etc/ssl"), "../passwd").unwrap().contains("root"));
    }
}
