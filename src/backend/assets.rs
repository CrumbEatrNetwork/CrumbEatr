use crate::{config::CONFIG, env::token, metadata::set_index_metadata};
use base64::{engine::general_purpose, Engine as _};
use ic_certified_map::{labeled, labeled_hash, AsHashTree, Hash, RbTree};
use serde_bytes::ByteBuf;
use sha2::{Digest, Sha256};
use std::cell::RefCell;
use std::collections::HashMap;

pub type Headers = Vec<(String, String)>;

const LABEL: &[u8] = b"http_assets";

// Security fix: Replace unsafe static mut with thread-safe pattern
thread_local! {
    static ASSET_HASHES: RefCell<RbTree<Vec<u8>, Hash>> = RefCell::new(Default::default());
    static ASSETS: RefCell<HashMap<String, (Headers, Vec<u8>)>> = RefCell::new(Default::default());
}

pub static INDEX_HTML: &[u8] = include_bytes!("../../dist/frontend/index.html");
pub fn index_html_headers() -> Headers {
    vec![(
        "Content-Type".to_string(),
        "text/html; charset=UTF-8".to_string(),
    )]
}

pub fn load() {
    // Thread-local storage is automatically initialized, no unsafe needed

    add_asset(
        &["/", "/index.html"],
        index_html_headers(),
        set_index_metadata(INDEX_HTML),
    );

    add_asset(
        &["/index.js"],
        vec![
            ("Content-Type".to_string(), "text/javascript".to_string()),
            ("Content-Encoding".to_string(), "gzip".to_string()),
        ],
        include_bytes!("../../dist/frontend/index.js.gz").to_vec(),
    );

    // Says that the app can be put on a phone's Home Screen, where an iPhone allows notifications.
    add_asset(
        &["/app.webmanifest"],
        vec![(
            "Content-Type".to_string(),
            "application/manifest+json".to_string(),
        )],
        include_bytes!("../../dist/frontend/app.webmanifest").to_vec(),
    );

    // The script that shows notifications. A browser asks for it again on its own, so it's never
    // kept longer than a visit.
    add_asset(
        &["/sw.js"],
        vec![
            ("Content-Type".to_string(), "text/javascript".to_string()),
            ("Content-Encoding".to_string(), "gzip".to_string()),
            ("Cache-Control".to_string(), "no-cache".to_string()),
        ],
        include_bytes!("../../dist/frontend/sw.js.gz").to_vec(),
    );

    add_asset(
        &["/dfinity.js"],
        vec![
            ("Content-Type".to_string(), "text/javascript".to_string()),
            ("Content-Encoding".to_string(), "gzip".to_string()),
        ],
        include_bytes!("../../dist/frontend/dfinity.js.gz").to_vec(),
    );

    add_asset(
        &["/react.js"],
        vec![
            ("Content-Type".to_string(), "text/javascript".to_string()),
            ("Content-Encoding".to_string(), "gzip".to_string()),
        ],
        include_bytes!("../../dist/frontend/react.js.gz").to_vec(),
    );

    add_asset(
        &["/vendors.js"],
        vec![
            ("Content-Type".to_string(), "text/javascript".to_string()),
            ("Content-Encoding".to_string(), "gzip".to_string()),
        ],
        include_bytes!("../../dist/frontend/vendors.js.gz").to_vec(),
    );

    add_asset(
        &["/app-components.js"],
        vec![
            ("Content-Type".to_string(), "text/javascript".to_string()),
            ("Content-Encoding".to_string(), "gzip".to_string()),
        ],
        include_bytes!("../../dist/frontend/app-components.js.gz").to_vec(),
    );

    add_asset(
        &["/favicon.ico"],
        vec![
            (
                "Content-Type".to_string(),
                "image/vnd.microsoft.icon".to_string(),
            ),
            ("Cache-Control".to_string(), "public".to_string()),
        ],
        include_bytes!("../../dist/frontend/favicon.ico").to_vec(),
    );

    add_asset(
        &["/favicon.svg"],
        vec![
            ("Content-Type".to_string(), "image/svg+xml".to_string()),
            ("Cache-Control".to_string(), "public".to_string()),
        ],
        include_bytes!("../../dist/frontend/favicon.svg").to_vec(),
    );

    add_asset(
        &["/_/raw/apple-touch-icon.png"],
        vec![
            ("Content-Type".to_string(), "image/png".to_string()),
            ("Cache-Control".to_string(), "public".to_string()),
        ],
        include_bytes!("../../dist/frontend/apple-touch-icon.png").to_vec(),
    );

    add_asset(
        &["/_/raw/social-image.jpg"],
        vec![
            ("Content-Type".to_string(), "image/jpeg".to_string()),
            ("Cache-Control".to_string(), "public".to_string()),
        ],
        include_bytes!("../../dist/frontend/social-image.jpg").to_vec(),
    );

    // Placeholder shown for users without a custom avatar (see http.rs /avatar route).
    add_asset(
        &["/_/raw/default-avatar.png"],
        vec![
            ("Content-Type".to_string(), "image/png".to_string()),
            ("Cache-Control".to_string(), "public".to_string()),
        ],
        include_bytes!("../../dist/frontend/default-avatar.png").to_vec(),
    );

    add_asset(
        &["/font-regular.woff2"],
        vec![(
            "Content-Type".to_string(),
            "application/font-woff2".to_string(),
        )],
        include_bytes!("../../dist/frontend/font-regular.woff2").to_vec(),
    );

    add_asset(
        &["/font-bold.woff2"],
        vec![(
            "Content-Type".to_string(),
            "application/font-woff2".to_string(),
        )],
        include_bytes!("../../dist/frontend/font-bold.woff2").to_vec(),
    );

    add_asset(
        &["/ui-regular.woff2"],
        vec![(
            "Content-Type".to_string(),
            "application/font-woff2".to_string(),
        )],
        include_bytes!("../../dist/frontend/ui-regular.woff2").to_vec(),
    );

    add_asset(
        &["/ui-bold.woff2"],
        vec![(
            "Content-Type".to_string(),
            "application/font-woff2".to_string(),
        )],
        include_bytes!("../../dist/frontend/ui-bold.woff2").to_vec(),
    );

    add_asset(
        &["/ui-regular-ext.woff2"],
        vec![(
            "Content-Type".to_string(),
            "application/font-woff2".to_string(),
        )],
        include_bytes!("../../dist/frontend/ui-regular-ext.woff2").to_vec(),
    );

    add_asset(
        &["/ui-bold-ext.woff2"],
        vec![(
            "Content-Type".to_string(),
            "application/font-woff2".to_string(),
        )],
        include_bytes!("../../dist/frontend/ui-bold-ext.woff2").to_vec(),
    );

    add_asset(
        &["/names.woff2"],
        vec![(
            "Content-Type".to_string(),
            "application/font-woff2".to_string(),
        )],
        include_bytes!("../../dist/frontend/names.woff2").to_vec(),
    );

    add_asset(
        &["/text-250.woff2"],
        vec![(
            "Content-Type".to_string(),
            "application/font-woff2".to_string(),
        )],
        include_bytes!("../../dist/frontend/text-250.woff2").to_vec(),
    );

    add_asset(
        &["/text-500.woff2"],
        vec![(
            "Content-Type".to_string(),
            "application/font-woff2".to_string(),
        )],
        include_bytes!("../../dist/frontend/text-500.woff2").to_vec(),
    );

    add_asset(
        &["/text-250-ext.woff2"],
        vec![(
            "Content-Type".to_string(),
            "application/font-woff2".to_string(),
        )],
        include_bytes!("../../dist/frontend/text-250-ext.woff2").to_vec(),
    );

    add_asset(
        &["/text-500-ext.woff2"],
        vec![(
            "Content-Type".to_string(),
            "application/font-woff2".to_string(),
        )],
        include_bytes!("../../dist/frontend/text-500-ext.woff2").to_vec(),
    );

    let domains = Vec::from(CONFIG.domains);
    // Every website listed here can get the same identities as our frontend. So the staging
    // frontend must never be in the list of a production build.
    #[allow(unused_mut)]
    let mut alternative_origins = domains.clone();
    #[cfg(feature = "staging")]
    alternative_origins.push(CONFIG.staging);
    add_asset(
        &["/.well-known/ii-alternative-origins"],
        vec![
            ("Content-Type".to_string(), "application/json".to_string()),
            ("Cache-Control".to_string(), "public".to_string()),
        ],
        format!(
            "{{\"alternativeOrigins\": [ {} ]}}",
            alternative_origins
                .iter()
                .map(|domain| format!("\"https://{}\"", domain))
                .collect::<Vec<_>>()
                .join(",")
        )
        .as_bytes()
        .to_vec(),
    );

    // The name and the picture Internet Identity shows while somebody signs in to the app. The
    // picture has to come from this same address.
    #[cfg(not(feature = "staging"))]
    let shown_name = CONFIG.name.to_string();
    #[cfg(feature = "staging")]
    let shown_name = format!("{} Staging", CONFIG.name);
    add_asset(
        &["/.well-known/ii-app-metadata"],
        vec![
            ("Content-Type".to_string(), "application/json".to_string()),
            ("Cache-Control".to_string(), "public".to_string()),
        ],
        format!(
            "{{\"name\":\"{}\",\"logo\":\"/_/raw/apple-touch-icon.png\"}}",
            shown_name
        )
        .as_bytes()
        .to_vec(),
    );

    // The canister that may notify our users, read by Internet Identity.
    if !CONFIG.push_sender.is_empty() {
        add_asset(
            &["/.well-known/ii-notification-senders"],
            vec![
                ("Content-Type".to_string(), "application/json".to_string()),
                ("Cache-Control".to_string(), "public".to_string()),
            ],
            format!("{{\"senders\":[\"{}\"]}}", CONFIG.push_sender)
                .as_bytes()
                .to_vec(),
        );
    }

    add_asset(
        &["/.well-known/ic-domains"],
        Default::default(),
        domains.join("\n").as_bytes().to_vec(),
    );

    ASSET_HASHES.with(|hashes| {
        set_certified_data(&labeled_hash(LABEL, &hashes.borrow().root_hash()));
    });
}

#[allow(unused_variables)]
pub fn set_certified_data(data: &[u8]) {
    #[cfg(test)]
    return;
    #[cfg(not(test))]
    ASSET_HASHES.with(|hashes| {
        ic_cdk::api::set_certified_data(&labeled_hash(LABEL, &hashes.borrow().root_hash()));
    });
}

fn add_asset(paths: &[&str], headers: Headers, bytes: Vec<u8>) {
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    let hash = hasher.finalize().into();
    for path in paths {
        ASSET_HASHES.with(|hashes| {
            hashes.borrow_mut().insert(path.as_bytes().to_vec(), hash);
        });
        ASSETS.with(|assets| {
            assets
                .borrow_mut()
                .insert(path.to_string(), (headers.clone(), bytes.clone()));
        });
    }
}

pub fn asset_certified(path: &str) -> Option<(Headers, ByteBuf)> {
    let (mut headers, bytes) = asset(path)?;
    headers.push(certificate_header(path));
    Some((headers, bytes))
}

pub fn asset(path: &str) -> Option<(Headers, ByteBuf)> {
    ASSETS.with(|assets| {
        let assets = assets.borrow();
        let (headers, bytes) = assets.get(path)?;
        Some((headers.clone(), ByteBuf::from(bytes.as_slice())))
    })
}

pub fn export_token_supply(total_supply: u128) {
    for (path, tokens) in &[
        ("total_supply", total_supply),
        ("maximum_supply", CONFIG.maximum_supply as u128),
    ] {
        add_asset(
            &[format!("/api/v1/{}", path).as_str()],
            vec![("Content-Type".to_string(), "application/json".to_string())],
            format!("{}", *tokens as f64 / token::base() as f64)
                .as_bytes()
                .to_vec(),
        )
    }
    ASSET_HASHES.with(|hashes| {
        set_certified_data(&labeled_hash(LABEL, &hashes.borrow().root_hash()));
    });
}

fn certificate_header(path: &str) -> (String, String) {
    let certificate = ic_cdk::api::data_certificate().expect("no certificate");
    let cbor_bytes = ASSET_HASHES.with(|hashes| {
        let hashes_ref = hashes.borrow();
        let witness = hashes_ref.witness(path.as_bytes());
        let tree = labeled(LABEL, witness);
        let mut serializer = serde_cbor::ser::Serializer::new(Vec::new());
        serializer.self_describe().expect("tagging failed");
        use serde::Serialize;
        tree.serialize(&mut serializer).expect("couldn't serialize");
        serializer.into_inner()
    });
    (
        "IC-Certificate".to_string(),
        format!(
            "certificate=:{}:, tree=:{}:",
            general_purpose::STANDARD.encode(certificate),
            general_purpose::STANDARD.encode(cbor_bytes)
        ),
    )
}

#[test]
fn test_assets() {
    load();

    // Every page visit requests it, so it has to be served by a query.
    let (headers, _) = asset("/favicon.svg").unwrap();
    assert_eq!(headers[0].1, "image/svg+xml");

    let (_, origins) = asset("/.well-known/ii-alternative-origins").unwrap();
    let origins: serde_json::Value = serde_json::from_slice(&origins).unwrap();
    let origins = origins["alternativeOrigins"].as_array().unwrap();
    assert!(!origins.is_empty());
    assert_eq!(
        origins.contains(&format!("https://{}", CONFIG.staging).into()),
        cfg!(feature = "staging")
    );
}

#[test]
fn test_token_supply_pages() {
    load();
    assert!(asset("/api/v1/total_supply").is_none());

    export_token_supply(43_671_225);
    let (headers, supply) = asset("/api/v1/total_supply").unwrap();
    assert_eq!(headers[0].1, "application/json");
    assert_eq!(supply.as_slice(), b"436712.25");
    let (_, maximum) = asset("/api/v1/maximum_supply").unwrap();
    assert_eq!(
        String::from_utf8(maximum.to_vec()).unwrap(),
        format!("{}", CONFIG.maximum_supply / token::base())
    );
}
