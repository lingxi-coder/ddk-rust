//! The copied files are what `crates/SOURCES` says.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

const ROOT: &str = env!("CARGO_MANIFEST_DIR");

/// What a changed file says about itself in its first lines.
const MARKS: [&str; 3] = ["Reduced from LingXi", "Changed from LingXi", "Written for DDK"];

#[test]
fn the_copied_files_are_what_the_list_says() {
    let root = Path::new(ROOT);
    let list = std::fs::read_to_string(root.join("crates/SOURCES")).unwrap();
    let mut listed = BTreeSet::new();
    for line in list.lines().filter(|line| !line.starts_with('#')) {
        let mut words = line.splitn(3, ' ');
        let mut word = || words.next().unwrap();
        let (kind, sum, name) = (word(), word(), word());
        let bytes = std::fs::read(root.join(name)).unwrap_or_else(|_| panic!("{name} is missing"));
        let found: String = Sha256::digest(&bytes).iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(found, sum, "{name} was changed; its source is LingXi");
        let start = String::from_utf8_lossy(&bytes[..bytes.len().min(400)]).into_owned();
        let is_marked = MARKS.iter().any(|mark| start.contains(mark));
        assert_eq!(is_marked, kind != "=", "{name} is listed as `{kind}`");
        listed.insert(name.to_owned());
    }
    // The licence and the settings of the formatter are for the whole folder.
    let own = ["SOURCES", "LICENSE", "rustfmt.toml"].map(|name| format!("crates/{name}"));
    let mut found = BTreeSet::new();
    for folder in ["crates", "docs", "scripts", "third_party"] {
        files(&root.join(folder), &mut |path| {
            let name = path.strip_prefix(root).unwrap().to_str().unwrap().to_owned();
            if !own.contains(&name) && path.file_name().unwrap() != ".DS_Store" {
                found.insert(name);
            }
        });
    }
    let extra: Vec<_> = found.difference(&listed).collect();
    assert!(extra.is_empty(), "not in the list: {extra:?}");
}

fn files(folder: &Path, note: &mut impl FnMut(PathBuf)) {
    for entry in std::fs::read_dir(folder).unwrap() {
        let path = entry.unwrap().path();
        match path.is_dir() {
            true => files(&path, note),
            false => note(path),
        }
    }
}
