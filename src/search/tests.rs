use super::*;

fn folders(rows: &[(u64, u64, &str)]) -> BTreeMap<u64, (u64, Option<String>)> {
    rows.iter()
        .map(|&(scope, parent, name)| (scope, (parent, Some(name.to_string()))))
        .collect()
}

#[test]
fn a_property_is_named_without_its_number() {
    assert_eq!(
        property_name("4631F-System_Search_GatherTime"),
        "System_Search_GatherTime"
    );
    assert_eq!(property_name("33-System_ItemUrl"), "System_ItemUrl");
    assert_eq!(property_name("WorkID"), "WorkID");
}

#[test]
fn bytes_that_are_not_strings_are_not_read_as_strings() {
    let utf16 = |s: &str| -> Vec<u8> { s.encode_utf16().flat_map(u16::to_le_bytes).collect() };
    assert_eq!(
        strings(&utf16("link\0program\0")),
        Some(vec!["link".into(), "program".into()])
    );
    assert_eq!(strings(&[1, 0, 2]), None, "odd length");
    assert_eq!(strings(&[0x00, 0xd8]), None, "a lone surrogate");
    assert_eq!(strings(&[1, 0]), None, "a control character");
    assert_eq!(strings(&[0, 0]), None, "nothing");
}

#[test]
fn folders_that_loop_end_the_path() {
    let found = crawled(&folders(&[(2, 3, "a/"), (3, 2, "b/")]), 2, Some("x"));
    assert!(found.partial);
    assert_eq!(found.url, "b/a/x", "each folder once");
}

#[test]
fn a_missing_folder_leaves_a_partial_path() {
    let found = crawled(&folders(&[(6, 5, "Users/")]), 6, Some("a.txt"));
    assert_eq!(found.url, "Users/a.txt");
    assert!(found.partial);
}

#[test]
fn a_long_chain_is_cut_from_the_start_and_says_so() {
    let long = "d".repeat(MAX_PATH);
    let rows = [
        (2, 1, "file:"),
        (3, 2, long.as_str()),
        (4, 3, long.as_str()),
    ];
    let found = crawled(&folders(&rows), 4, Some("leaf.txt"));
    assert!(found.cut && found.partial);
    assert!(found.url.ends_with("leaf.txt"));
    assert!(found.url.chars().count() <= MAX_PATH);
}

#[test]
fn slashes_right_after_the_scheme_are_part_of_the_url() {
    let rows = [(2, 1, "winrt:"), (3, 2, "//")];
    assert_eq!(
        crawled(&folders(&rows), 3, Some("{S-1-5}")).url,
        "winrt://{S-1-5}"
    );
    let rows = [(2, 1, "file:"), (3, 2, "//"), (4, 3, "server/")];
    let found = crawled(&folders(&rows), 4, Some("a.txt"));
    assert_eq!(file_path(&found.url).as_deref(), Some("\\\\server\\a.txt"));
}

#[test]
fn an_unread_name_leaves_a_partial_path() {
    let rows = [(2, 1, "file:"), (3, 2, "C:")];
    assert!(crawled(&folders(&rows), 3, None).partial);
    let mut chain = folders(&rows);
    chain.insert(4, (3, None));
    assert!(crawled(&chain, 4, Some("a.txt")).partial);
}
