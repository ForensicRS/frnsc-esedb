use super::*;
use crate::fixtures::webcache::{DOWNLOAD, download_record, title_store};

#[test]
fn a_container_s_name_says_what_it_holds() {
    for (name, kind) in [
        ("Content", Kind::Cache),
        ("History", Kind::History),
        ("MSHist012018091820180919", Kind::DailyHistory),
        ("MSHist012018091020180917", Kind::WeeklyHistory),
        ("Cookies", Kind::Cookies),
        ("iedownload", Kind::Download),
        ("DOMStore", Kind::DomStorage),
        ("MicrosoftEdge_DOMStore", Kind::DomStorage),
        ("MicrosoftEdge_iecompatua", Kind::CompatList),
        ("BackgroundTransferApi", Kind::Other),
        ("MSHist01", Kind::Other),
    ] {
        assert_eq!(Kind::of(Some(name)), kind, "{name}");
    }
    assert_eq!(Kind::of(None), Kind::Unknown);
}

#[test]
fn a_download_s_strings_are_told_apart_by_their_shape() {
    let all = download(&download_record(&DOWNLOAD)).unwrap();
    assert_eq!(all.referrer.as_deref(), Some(DOWNLOAD[0]));
    assert_eq!(all.mime_type.as_deref(), Some(DOWNLOAD[1]));
    assert_eq!(all.temp_path, DOWNLOAD[2]);
    assert_eq!(all.source_url, DOWNLOAD[3]);
    assert_eq!(all.target_path, DOWNLOAD[4]);
    // Without a referrer or a type, and after signer text that is neither.
    let bare = download(&download_record(&[
        "Signer, Inc.",
        DOWNLOAD[2],
        DOWNLOAD[3],
        DOWNLOAD[4],
    ]))
    .unwrap();
    assert_eq!((bare.referrer, bare.mime_type), (None, None));
    assert_eq!(bare.source_url, DOWNLOAD[3]);
}

#[test]
fn a_download_of_another_shape_is_not_guessed_at() {
    for strings in [
        &[DOWNLOAD[2], DOWNLOAD[3]][..],
        &[DOWNLOAD[0], DOWNLOAD[3], DOWNLOAD[4]],
        &[DOWNLOAD[2], "not a url", DOWNLOAD[4]],
        &[],
    ] {
        assert_eq!(download(&download_record(strings)), None, "{strings:?}");
    }
    let mut cut = download_record(&DOWNLOAD);
    cut.truncate(cut.len() - 3);
    assert_eq!(download(&cut), None);
    assert_eq!(download(&[0]), None);
}

#[test]
fn a_page_title_is_read_from_its_property_store() {
    let store = title_store("Iniciar sesión");
    assert_eq!(page_title(&store).as_deref(), Some("Iniciar sesión"));
    for cut in 0..store.len() {
        // Never a panic, never a title longer than what is there.
        let _ = page_title(&store[..cut]);
    }
    assert_eq!(page_title(&[0xff; 64]), None);
}

#[test]
fn a_local_time_is_written_without_a_zone() {
    assert_eq!(
        local_time(crate::fixtures::webcache::ACCESSED).as_deref(),
        Some("2018-09-18T14:00:00.0000000")
    );
    assert_eq!(local_time(0), None);
    assert_eq!(local_time(u64::MAX), None);
}

#[test]
fn a_cookie_domain_is_stored_reversed() {
    assert_eq!(domain_of("com.example.www"), "www.example.com");
    assert_eq!(domain_of("localhost"), "localhost");
}

#[test]
fn no_shape_of_header_block_shows_a_credential() {
    let utf16 = |s: &str| {
        s.encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<u8>>()
    };
    let wide = "HTTP/1.1 200 OK\r\nSet-Cookie: sid=SECRET\r\n";
    for block in [
        b"HTTP/1.1 200 OK\0Set-Cookie: sid=SECRET\0\0".to_vec(),
        b"HTTP/1.1 200 OK\rSet-Cookie: sid=SECRET\r".to_vec(),
        b"HTTP/1.1 200 OK\r\nSet-Cookie: a=1;\r\n sid=SECRET\r\n\r\n".to_vec(),
        b"Cookie : sid=SECRET\r\n".to_vec(),
        b"X-Authorization:sid=SECRET".to_vec(),
        utf16(wide),
        utf16("Cookie: sid=SECRET\r\n"),
        [b"\x01".to_vec(), utf16("Cookie: sid=SECRET\r\n")].concat(),
    ] {
        let shown = http_headers(&block).unwrap_or_else(|| panic!("{block:?} is headers"));
        assert!(!shown.contains("SECRET"), "{block:?} gave {shown:?}");
    }
    assert_eq!(http_headers(b"\x00\x01binary"), None);
}
