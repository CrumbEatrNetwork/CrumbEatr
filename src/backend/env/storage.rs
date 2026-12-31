use crate::{
    canisters::{self, CanisterInstallMode},
    mutate, read,
};
use candid::Principal;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

use super::config::CONFIG;
use super::user::Avatar;

/// The position of an image in a bucket: the offset and the length.
pub type Position = (u64, usize);

/// The first bytes of a bucket contain the offset for the next image.
const FIRST_OFFSET: u64 = 8;

#[derive(Default, Serialize, Deserialize)]
pub struct Storage {
    pub buckets: BTreeMap<Principal, u64>,
    /// Images that have to be erased.
    #[serde(default)]
    erasures: Vec<(Principal, Position)>,
}

const BUCKET_WASM_GZ: &[u8] =
    include_bytes!("../../../target/wasm32-unknown-unknown/release/bucket.wasm.gz");

impl Storage {
    async fn allocate_space() -> Result<Principal, String> {
        if let Some(id) = read(|state| {
            state
                .storage
                .buckets
                .iter()
                .find_map(|(id, size)| (*size < CONFIG.max_bucket_size).then_some(*id))
        }) {
            return Ok(id);
        }
        let id = crate::canisters::new().await?;
        mutate(|state| {
            state.storage.buckets.insert(id, 0);
            state.logger.debug(format!("New bucket {} created.", id));
        });
        canisters::install(id, BUCKET_WASM_GZ, CanisterInstallMode::Install).await?;
        mutate(|state| {
            state
                .logger
                .debug(format!("WASM installed to bucket {}.", id));
        });
        Ok(id)
    }

    pub async fn write_to_bucket(blob: &[u8]) -> Result<(Principal, u64), String> {
        let id = Storage::allocate_space().await?;
        let response = canisters::call_canister_raw(id, "write", blob)
            .await
            .map_err(|err| format!("couldn't call write on a bucket: {:?}", err))?;
        let mut offset_bytes: [u8; 8] = Default::default();
        offset_bytes.copy_from_slice(&response);
        let offset = u64::from_be_bytes(offset_bytes);
        mutate(|state| state.storage.buckets.insert(id, offset + blob.len() as u64));
        Ok((id, offset))
    }

    /// Schedules images of deleted posts for being erased: everyone who knows the address of an
    /// image can open it, even if the post doesn't exist anymore. Expects the files of a post, their
    /// keys have the form `<image id>@<bucket id>`.
    pub fn schedule_erasure(&mut self, files: impl IntoIterator<Item = (String, Position)>) {
        for (key, position) in files {
            let bucket = key
                .split('@')
                .nth(1)
                .and_then(|id| Principal::from_text(id).ok())
                .filter(|id| self.buckets.contains_key(id));
            if let (Some(id), true) = (bucket, position.0 >= FIRST_OFFSET) {
                self.erasures.push((id, position));
            }
        }
    }

    /// The same for an avatar that isn't used anymore.
    pub fn schedule_avatar_erasure(&mut self, avatar: Option<Avatar>) {
        self.schedule_erasure(
            avatar.map(|(bucket, offset, length)| (format!("avatar@{}", bucket), (offset, length))),
        );
    }

    /// Overwrites all scheduled images with zeros. If a bucket doesn't answer, the rest has to wait
    /// for the next run.
    pub async fn erase_images() {
        // If there is another run, it'll take care of all new images too.
        let Ok(_lock) = canisters::lock("erase_images") else {
            return;
        };
        while let Some((id, (offset, length))) = read(|state| {
            state
                .accepts_new_calls()
                .ok()
                .and_then(|_| state.storage.erasures.first().copied())
        }) {
            let mut args = offset.to_be_bytes().to_vec();
            args.resize(args.len() + length, 0);
            let result = canisters::call_canister_raw(id, "write_at_offset", &args).await;
            if let Err(err) = result {
                mutate(|state| {
                    state.logger.error(format!(
                        "couldn't erase an image in bucket {}: {:?}",
                        id, err
                    ))
                });
                return;
            }
            mutate(|state| {
                state
                    .storage
                    .erasures
                    .retain(|entry| entry != &(id, (offset, length)))
            });
        }
    }
}

#[allow(dead_code)]
pub async fn upgrade_buckets() {
    for id in read(|state| state.storage.buckets.keys().cloned().collect::<Vec<_>>()) {
        if let Err(err) = canisters::install(id, BUCKET_WASM_GZ, CanisterInstallMode::Upgrade).await
        {
            mutate(|state| {
                state
                    .logger
                    .error(format!("couldn't upgrade bucket {}: {}", id, err))
            });
        };
    }
    mutate(|state| {
        state
            .logger
            .debug("Successfully upgraded all storage buckets.")
    });
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Returns the positions of all images that will be erased.
    pub fn scheduled(storage: &Storage) -> Vec<Position> {
        storage
            .erasures
            .iter()
            .map(|(_, position)| *position)
            .collect()
    }

    #[test]
    fn test_scheduling_of_erasures() {
        let bucket = Principal::from_slice(&[1; 10]);
        let unknown = Principal::from_slice(&[2; 10]);
        let mut storage = Storage::default();
        storage.buckets.insert(bucket, 1000);

        storage.schedule_erasure(vec![
            (format!("aaaaaaaa@{}", bucket), (8, 10)),
            (format!("bbbbbbbb@{}", bucket), (18, 500)),
            // this would damage the pointer to the next free offset
            (format!("cccccccc@{}", bucket), (0, 10)),
            (format!("dddddddd@{}", bucket), (7, 10)),
            // not our bucket
            (format!("eeeeeeee@{}", unknown), (8, 10)),
            ("ffffffff".into(), (8, 10)),
            ("gggggggg@nonsense".into(), (8, 10)),
        ]);
        assert_eq!(
            storage.erasures,
            vec![(bucket, (8, 10)), (bucket, (18, 500))]
        );

        // The versions before this feature don't have this field.
        #[derive(Serialize)]
        struct OldStorage {
            buckets: BTreeMap<Principal, u64>,
        }
        let bytes = serde_cbor::to_vec(&OldStorage {
            buckets: storage.buckets.clone(),
        })
        .unwrap();
        let restored: Storage = serde_cbor::from_slice(&bytes).unwrap();
        assert_eq!(restored.buckets, storage.buckets);
        assert!(restored.erasures.is_empty());

        // Scheduled erasures survive an upgrade.
        let bytes = serde_cbor::to_vec(&storage).unwrap();
        let restored: Storage = serde_cbor::from_slice(&bytes).unwrap();
        assert_eq!(restored.erasures, storage.erasures);
    }
}
