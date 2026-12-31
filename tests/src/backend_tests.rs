use std::path::Path;

use candid::{decode_one, encode_args, encode_one, Principal};
use pocket_ic::{ErrorCode, PocketIc};

use crate::bucket_tests::image;
use crate::{controller, get_wasm, setup, setup_from_snapshot, CanisterId};

/// Creates a user for the caller. Only canisters built with the `dev` feature have this method,
/// and the tests using it can't test anything without it: they fail then, because a test that
/// leaves early is counted as passed.
fn create_test_user(pic: &PocketIc, backend: CanisterId, caller: Principal, name: &str) -> u64 {
    let result = pic.update_call(
        backend,
        caller,
        "create_test_user",
        encode_one(name).unwrap(),
    );

    match result {
        Ok(blob) => decode_one(&blob).unwrap(),
        // inspect_message refuses unknown methods before the call can fail with "method not
        // found".
        Err(err)
            if matches!(
                err.error_code,
                ErrorCode::CanisterMethodNotFound | ErrorCode::CanisterRejectedMessage
            ) =>
        {
            panic!(
                "the canister has no create_test_user method: build it with the `dev` feature \
                 first (make e2e_build)"
            )
        }
        Err(err) => unreachable!("{}", err),
    }
}

fn add_post(
    pic: &PocketIc,
    backend: CanisterId,
    caller: Principal,
    body: &str,
    blobs: Vec<(String, Vec<u8>)>,
    parent: Option<u64>,
) -> Result<u64, String> {
    let realm: Option<u64> = None;
    let extension: Option<Vec<u8>> = None;

    let blob = pic
        .update_call(
            backend,
            caller,
            "add_post",
            encode_args((body, blobs, parent, realm, extension)).unwrap(),
        )
        .unwrap();

    decode_one(&blob).unwrap()
}

fn posts(
    pic: &PocketIc,
    backend: CanisterId,
    caller: Principal,
    post_ids: Vec<u64>,
) -> Vec<serde_json::Value> {
    let blob = pic
        .query_call(
            backend,
            caller,
            "posts",
            serde_json::json!(post_ids).to_string().as_bytes().to_vec(),
        )
        .unwrap();

    let posts: serde_json::Value = serde_json::from_slice(&blob).unwrap();
    let posts = posts.as_array().unwrap();
    posts.clone()
}

fn users(pic: &PocketIc, backend: CanisterId, caller: Principal) -> Vec<serde_json::Value> {
    let blob = pic.query_call(backend, caller, "users", vec![]).unwrap();

    let users: serde_json::Value = serde_json::from_slice(&blob).unwrap();
    let users = users.as_array().unwrap();
    users.clone()
}

fn journal(
    pic: &PocketIc,
    backend: CanisterId,
    caller: Principal,
    user: &str,
) -> Vec<serde_json::Value> {
    let blob = pic
        .query_call(
            backend,
            caller,
            "journal",
            serde_json::json!([user, 0, 0])
                .to_string()
                .as_bytes()
                .to_vec(),
        )
        .unwrap();

    let posts: serde_json::Value = serde_json::from_slice(&blob).unwrap();
    let posts = posts.as_array().unwrap();
    posts.clone()
}

fn set_avatar(
    pic: &PocketIc,
    backend: CanisterId,
    caller: Principal,
    picture: &[u8],
) -> Result<(), String> {
    let blob = pic
        .update_call(
            backend,
            caller,
            "set_avatar",
            encode_one(serde_bytes::ByteBuf::from(picture.to_vec())).unwrap(),
        )
        .unwrap();
    decode_one(&blob).unwrap()
}

fn remove_avatar(pic: &PocketIc, backend: CanisterId, caller: Principal) -> Result<(), String> {
    let blob = pic
        .update_call(backend, caller, "remove_avatar", encode_args(()).unwrap())
        .unwrap();
    decode_one(&blob).unwrap()
}

/// Where the avatar of the user is stored: the bucket, the offset and the length.
fn avatar(
    pic: &PocketIc,
    backend: CanisterId,
    caller: Principal,
    name: &str,
) -> Option<(Principal, u64, usize)> {
    let blob = pic
        .query_call(
            backend,
            caller,
            "user",
            serde_json::json!([name]).to_string().as_bytes().to_vec(),
        )
        .unwrap();
    let user: serde_json::Value = serde_json::from_slice(&blob).unwrap();
    assert_eq!(user["name"], name);
    let place = user["avatar"].as_array()?;
    Some((
        Principal::from_text(place[0].as_str().unwrap()).unwrap(),
        place[1].as_u64().unwrap(),
        place[2].as_u64().unwrap() as usize,
    ))
}

/// Gives the canisters the time to finish what they started after an answer.
fn settle(pic: &PocketIc) {
    for _ in 0..10 {
        pic.tick();
    }
}

#[test]
fn test_unused_avatars_are_erased() {
    let (pic, backend) = setup("crumbeatr");
    // The first image needs a bucket.
    pic.add_cycles(backend, 10_000_000_000_000);
    let caller = Principal::from_slice(&[1; 29]);
    create_test_user(&pic, backend, caller, "avatars");
    let pictures: Vec<Vec<u8>> = (1..=4u8).map(|i| vec![i; 1000 * i as usize]).collect();
    let erased = |len| vec![0; len];

    assert_eq!(avatar(&pic, backend, caller, "avatars"), None);
    set_avatar(&pic, backend, caller, &pictures[0]).unwrap();
    let (bucket, first_offset, len) = avatar(&pic, backend, caller, "avatars").unwrap();
    assert_eq!(image(&pic, bucket, first_offset, len), pictures[0]);

    // The image of a post, right after the avatar: it has to stay as it is all the time.
    let post_id = add_post(
        &pic,
        backend,
        caller,
        "![](/blob/aaaaaaaa)",
        vec![("aaaaaaaa".to_string(), pictures[1].clone())],
        None,
    )
    .unwrap();
    let post = posts(&pic, backend, caller, vec![post_id]).remove(0);
    let files = post["files"].as_object().unwrap();
    assert_eq!(files.len(), 1);
    let position = files[&format!("aaaaaaaa@{}", bucket)].as_array().unwrap();
    let post_image = || {
        image(
            &pic,
            bucket,
            position[0].as_u64().unwrap(),
            position[1].as_u64().unwrap() as usize,
        )
    };
    assert_eq!(post_image(), pictures[1]);

    // A new avatar: the old one is erased.
    set_avatar(&pic, backend, caller, &pictures[2]).unwrap();
    settle(&pic);
    let (_, second_offset, len) = avatar(&pic, backend, caller, "avatars").unwrap();
    assert_ne!(second_offset, first_offset);
    assert_eq!(image(&pic, bucket, second_offset, len), pictures[2]);
    assert_eq!(
        image(&pic, bucket, first_offset, pictures[0].len()),
        erased(pictures[0].len())
    );
    assert_eq!(post_image(), pictures[1]);

    // No avatar: the last one is erased.
    remove_avatar(&pic, backend, caller).unwrap();
    settle(&pic);
    assert_eq!(avatar(&pic, backend, caller, "avatars"), None);
    assert_eq!(image(&pic, bucket, second_offset, len), erased(len));
    assert_eq!(post_image(), pictures[1]);

    // The bucket doesn't answer: the image is erased by the next hourly run.
    set_avatar(&pic, backend, caller, &pictures[3]).unwrap();
    settle(&pic);
    let (_, third_offset, len) = avatar(&pic, backend, caller, "avatars").unwrap();
    pic.stop_canister(bucket, Some(backend)).unwrap();
    remove_avatar(&pic, backend, caller).unwrap();
    settle(&pic);
    assert_eq!(avatar(&pic, backend, caller, "avatars"), None);
    pic.start_canister(bucket, Some(backend)).unwrap();
    assert_eq!(image(&pic, bucket, third_offset, len), pictures[3]);
    pic.advance_time(std::time::Duration::from_secs(60 * 60 + 15 * 60));
    for _ in 0..3 {
        settle(&pic);
    }
    assert_eq!(image(&pic, bucket, third_offset, len), erased(len));
    assert_eq!(post_image(), pictures[1]);
}

#[test]
fn test_add_post() {
    let (pic, backend) = setup("crumbeatr");

    create_test_user(&pic, backend, controller(), "test");
    let post_id = add_post(&pic, backend, controller(), "lorem ipsum", vec![], None).unwrap();
    let post = &posts(&pic, backend, controller(), vec![post_id])[0];

    assert_eq!(post.get("id").unwrap().as_u64().unwrap(), post_id);
    assert_eq!(post.get("body").unwrap().as_str().unwrap(), "lorem ipsum");
}

#[test]
fn test_add_post_rejects_proposal_extension() {
    let (pic, backend) = setup("crumbeatr");
    create_test_user(&pic, backend, controller(), "test");
    let blobs: Vec<(String, Vec<u8>)> = Vec::new();
    let parent: Option<u64> = None;
    let realm: Option<String> = None;
    let extension = Some(br#"{"Proposal":0}"#.to_vec());
    let blob = pic
        .update_call(
            backend,
            controller(),
            "add_post",
            encode_args(("fake proposal", blobs, parent, realm, extension)).unwrap(),
        )
        .unwrap();
    let result: Result<u64, String> = decode_one(&blob).unwrap();
    assert_eq!(result, Err("invalid extension".into()));
}

#[test]
fn test_cold_wallet_cannot_act_as_user() {
    let (pic, backend) = setup("crumbeatr");
    let user_id = create_test_user(&pic, backend, controller(), "test");
    let call = |caller: Principal, method: &str, arg: Vec<u8>| -> Result<(), String> {
        decode_one(&pic.update_call(backend, caller, method, arg).unwrap()).unwrap()
    };

    // Nobody can link a wallet without the approval of the user.
    let wallet = Principal::from_slice(&[1, 2, 3]);
    assert_eq!(
        call(wallet, "link_cold_wallet", encode_one(user_id).unwrap()),
        Err("the owner of the account has to approve this wallet first".into())
    );
    assert_eq!(
        call(
            controller(),
            "expect_cold_wallet",
            encode_one(wallet).unwrap()
        ),
        Ok(())
    );
    assert_eq!(
        call(wallet, "link_cold_wallet", encode_one(user_id).unwrap()),
        Ok(())
    );

    // The linked wallet must not be able to act on behalf of the user.
    let blobs: Vec<(String, Vec<u8>)> = Vec::new();
    let parent: Option<u64> = None;
    let realm: Option<String> = None;
    let extension: Option<Vec<u8>> = None;
    let error = pic
        .update_call(
            backend,
            wallet,
            "add_post",
            encode_args(("posted as the user", blobs, parent, realm, extension)).unwrap(),
        )
        .unwrap_err();
    assert_eq!(error.error_code, ErrorCode::CanisterRejectedMessage);
    // The user themselves is not affected.
    assert!(add_post(&pic, backend, controller(), "hello", vec![], None).is_ok());
}

#[test]
fn test_upgrades() {
    let (pic, backend) = setup("crumbeatr");

    create_test_user(&pic, backend, controller(), "test");

    let mut post_ids = vec![];
    let mut bodies = vec![];
    for i in 0..100 {
        let body = format!("lorem ipsum {}", i);
        let post_id = add_post(&pic, backend, controller(), &body, vec![], None).unwrap();
        post_ids.push(post_id);
        bodies.push(body);
    }

    pic.upgrade_canister(
        backend,
        get_wasm("crumbeatr"),
        controller().as_slice().to_vec(),
        Some(controller()),
    )
    .unwrap();

    // Wait 10 rounds to complete post-upgrade tasks.
    for _ in 0..10 {
        pic.advance_time(std::time::Duration::from_secs(1));
        pic.tick();
    }

    pic.upgrade_canister(
        backend,
        get_wasm("crumbeatr"),
        controller().as_slice().to_vec(),
        Some(controller()),
    )
    .unwrap();

    // Wait 10 rounds to complete post-upgrade tasks.
    for _ in 0..10 {
        pic.advance_time(std::time::Duration::from_secs(1));
        pic.tick();
    }

    let posts = &posts(&pic, backend, controller(), post_ids.clone());

    for (post_id, (post, body)) in post_ids.iter().zip(posts.iter().zip(bodies.iter())) {
        assert_eq!(post.get("id").unwrap().as_u64().unwrap(), *post_id);
        assert_eq!(post.get("body").unwrap().as_str().unwrap(), *body);
    }
}

/// Needs a backup of the canister's data in `./snapshot`, which is never part of the repository.
/// Run it with `cargo test -- --ignored`.
#[test]
#[ignore = "needs a backup of the canister's data in ./snapshot"]
fn test_upgrade_from_snapshot() {
    let snapshot = Path::new("./snapshot");
    let old_wasm = Path::new("./snapshot/crumbeatr.wasm.gz");
    let (pic, backend) = setup_from_snapshot(old_wasm, snapshot);

    let old_users = users(&pic, backend, controller());
    assert!(old_users.len() >= 4000);
    assert_eq!(old_users[0].as_array().unwrap()[0].as_u64().unwrap(), 0);
    assert_eq!(old_users[0].as_array().unwrap()[1].as_str().unwrap(), "Y");

    let old_posts = journal(&pic, backend, controller(), "Y");
    assert!(old_posts.len() >= 10);

    pic.upgrade_canister(
        backend,
        get_wasm("crumbeatr"),
        controller().as_slice().to_vec(),
        Some(controller()),
    )
    .unwrap();

    // Wait 10 rounds to complete post-upgrade tasks.
    for _ in 0..10 {
        pic.advance_time(std::time::Duration::from_secs(1));
        pic.tick();
    }

    let new_users = users(&pic, backend, controller());
    assert_eq!(old_users, new_users);

    let new_posts = journal(&pic, backend, controller(), "Y");
    assert_eq!(old_posts, new_posts);
}
