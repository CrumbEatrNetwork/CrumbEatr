use candid::{decode_one, encode_one, CandidType, Principal};
use pocket_ic::PocketIc;
use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;

use crate::{controller, setup};

// HTTP request and responst headers.
type Headers = Vec<(String, String)>;

#[derive(CandidType, Serialize)]
struct HttpRequest {
    url: String,
    headers: Headers,
}

#[derive(CandidType, Default, Deserialize)]
struct HttpResponse {
    status_code: u16,
    headers: Headers,
    body: ByteBuf,
    upgrade: Option<bool>,
}

/// Reads stored bytes the way a browser does.
pub(crate) fn image(pic: &PocketIc, bucket: Principal, offset: u64, len: usize) -> Vec<u8> {
    let request = HttpRequest {
        url: format!("/image?offset={}&len={}", offset, len),
        headers: vec![],
    };
    let bytes = pic
        .query_call(
            bucket,
            Principal::anonymous(),
            "http_request",
            encode_one(request).unwrap(),
        )
        .unwrap();
    let response: HttpResponse = decode_one(&bytes).unwrap();
    response.body.into_vec()
}

#[test]
fn test_http_image() {
    let (pic, bucket) = setup("bucket");
    let blob = pic
        .update_call(bucket, controller(), "write", "lorem".as_bytes().to_vec())
        .unwrap();
    let offset = u64::from_be_bytes(blob.try_into().unwrap());

    let request = HttpRequest {
        url: format!("/image?offset={}&len=5", offset),
        headers: vec![],
    };

    let bytes = pic
        .query_call(
            bucket,
            Principal::anonymous(),
            "http_request",
            encode_one(request).unwrap(),
        )
        .unwrap();
    let response: HttpResponse = decode_one(&bytes).unwrap();

    assert_eq!(response.body, "lorem".as_bytes(),);

    assert_eq!(
        response.headers,
        vec![
            ("Content-Type".to_string(), "image/png".to_string()),
            (
                "Cache-Control".to_string(),
                "public, max-age=1000000".to_string()
            )
        ]
    );
}
