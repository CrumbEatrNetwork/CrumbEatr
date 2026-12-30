//! Notifications on members' devices.
//!
//! This canister only says who did what for whom. Another canister (`CONFIG.push_sender`) hands
//! that to the devices a member has switched on. Nothing is awaited: an event is a one-way message,
//! so the sender can neither delay nor fail anything here. Without a sender nothing is collected.

use super::config::CONFIG;
use super::{Time, HOUR};
use candid::{CandidType, Principal};
use std::cell::RefCell;
use std::collections::HashMap;

/// The longest line of a post that is handed over. The sender cuts to its own limit as well.
pub const PREVIEW_CHARS: usize = 120;

#[derive(CandidType, Clone, Debug, PartialEq)]
pub struct Event {
    pub to: Principal,
    pub kind: String,
    pub name: String,
    pub text: String,
    pub url: String,
    pub key: String,
}

// Events wait here from the moment the state changes until the method that changed it is done.
const WAITING_MAX: usize = 100;

// A member's devices change rarely: switched on, switched off, renewed once a month.
const DEVICE_CHANGES_AN_HOUR: u32 = 30;
const DEVICE_CHANGES_KEPT: usize = 10_000;

thread_local! {
    static WAITING: RefCell<Vec<Event>> = const { RefCell::new(Vec::new()) };
    // Who changed a device lately: since when it is counted, and how often.
    static DEVICE_CHANGES: RefCell<HashMap<Principal, (Time, u32)>> = RefCell::new(HashMap::new());
}

/// Whether a member may still change a device this hour. Changes nothing: for the check that turns
/// messages away before they cost anything.
pub fn device_changes_left(member: Principal, now: Time) -> bool {
    DEVICE_CHANGES.with_borrow(|changes| {
        changes.get(&member).is_none_or(|(since, count)| {
            now.saturating_sub(*since) >= HOUR || *count < DEVICE_CHANGES_AN_HOUR
        })
    })
}

// Counts one more change of a member's devices and says whether it is still within the hour's limit.
fn device_change_allowed(member: Principal, now: Time) -> bool {
    DEVICE_CHANGES.with_borrow_mut(|changes| {
        if changes.len() >= DEVICE_CHANGES_KEPT {
            changes.retain(|_, (since, _)| now.saturating_sub(*since) < HOUR);
        }
        let (since, count) = changes.entry(member).or_insert((now, 0));
        if now.saturating_sub(*since) >= HOUR {
            (*since, *count) = (now, 0);
        }
        *count = count.saturating_add(1);
        *count <= DEVICE_CHANGES_AN_HOUR
    })
}

pub fn sender() -> Option<Principal> {
    Principal::from_text(CONFIG.push_sender).ok()
}

/// Notes that `name` did something (`kind`) that the member with the principal `to` is notified
/// about in the inbox as well. `url` is where a tap on the notification leads inside the app,
/// `key` says what it is about.
pub fn collect(to: Principal, kind: &str, name: &str, text: String, url: String, key: String) {
    if CONFIG.push_sender.is_empty() {
        return;
    }
    WAITING.with_borrow_mut(|waiting| {
        if waiting.len() < WAITING_MAX {
            waiting.push(Event {
                to,
                kind: kind.into(),
                name: name.into(),
                text,
                url,
                key,
            });
        }
    });
}

pub fn take() -> Vec<Event> {
    WAITING.with_borrow_mut(std::mem::take)
}

/// Hands everything collected to the sender. Only to be called from an update method.
pub fn send_collected() {
    let events = take();
    let Some(_sender) = sender() else {
        return;
    };
    #[cfg(not(test))]
    for event in events {
        // A message that can't be queued is dropped: a notification is never worth a failed call.
        let _ = ic_cdk::notify(_sender, "event", (event,));
    }
    #[cfg(test)]
    drop(events);
}

/// Tells the sender that a device of this member was switched on or off. `hash` belongs to a
/// random value the device keeps; an empty one stands for all devices of the member.
pub fn set_device(member: Principal, hash: &str, on: bool, now: Time) -> Result<(), String> {
    let sender = sender().ok_or("notifications are not available")?;
    let hash = hex::decode(hash).map_err(|_| "invalid device")?;
    if !(hash.len() == 32 || hash.is_empty() && !on) {
        return Err("invalid device".into());
    }
    if !device_change_allowed(member, now) {
        return Err("too many changes, try again in an hour".into());
    }
    let _method = if on { "register" } else { "forget" };
    #[cfg(not(test))]
    ic_cdk::notify(sender, _method, (member, hash))
        .map_err(|err| format!("couldn't reach the sender: {:?}", err))?;
    #[cfg(test)]
    let _ = (sender, member, hash);
    Ok(())
}

/// The words of a post as one line of plain text, for a notification: no pictures, no addresses, no
/// formatting. A post without words is named by what it holds instead.
pub fn preview(body: &str, poll: bool) -> String {
    let mut words = String::new();
    // How many characters of `words` are not spaces. Once there are more than a preview holds, the
    // rest of the post can't change it any more, however long it is.
    let mut solid = 0;
    let (mut picture, mut video, mut link) = (false, false, false);
    let mut rest = body;
    // Only spaces since the line began: where a heading or a quote has its sign.
    let mut line_start = true;
    while !rest.is_empty() && solid <= PREVIEW_CHARS {
        // A picture: ![label](address)
        if let Some(after) = rest.strip_prefix("![") {
            if let Some((_, end)) = bracketed(after) {
                picture = true;
                rest = &after[end..];
                continue;
            }
        }
        // A link: [words](address)
        if let Some(after) = rest.strip_prefix('[') {
            if let Some((label, end)) = bracketed(after) {
                link = true;
                let label = &after[..label];
                solid += label.chars().filter(|c| !c.is_whitespace()).count();
                words.push_str(label);
                rest = &after[end..];
                line_start = false;
                continue;
            }
        }
        // A bare address
        if rest.starts_with("https://") || rest.starts_with("http://") {
            let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
            let address = &rest[..end];
            if address.contains("youtu.be/") || address.contains("youtube.com/") {
                video = true;
            } else {
                link = true;
            }
            words.push(' ');
            rest = &rest[end..];
            line_start = false;
            continue;
        }
        // Struck-out text keeps its words.
        if let Some(after) = rest.strip_prefix("~~") {
            rest = after;
            continue;
        }
        let c = rest.chars().next().expect("not empty");
        let next = rest[c.len_utf8()..].chars().next();
        let formatting = match c {
            '*' | '`' => true,
            // The sign of a quote, and of a heading (a tag has no space after its sign).
            '>' => line_start,
            '#' => line_start && matches!(next, Some(' ') | Some('#')),
            _ => false,
        };
        if !formatting {
            let shown = if c.is_control() { ' ' } else { c };
            if !shown.is_whitespace() {
                solid += 1;
            }
            words.push(shown);
        }
        if c == '\n' {
            line_start = true;
        } else if !(c == ' ' || c == '#' && formatting) {
            line_start = false;
        }
        rest = &rest[c.len_utf8()..];
    }
    let line = words.split_whitespace().collect::<Vec<_>>().join(" ");
    if !line.is_empty() {
        return match line.char_indices().nth(PREVIEW_CHARS) {
            Some((end, _)) => format!("{}…", line[..end].trim_end()),
            None => line,
        };
    }
    match (poll, picture, video, link) {
        (true, ..) => "Poll",
        (_, true, ..) => "Picture",
        (_, _, true, _) => "Video",
        (_, _, _, true) => "Link",
        _ => "",
    }
    .into()
}

// The length of the label and of the whole `label](address)`, if `after` starts with one.
fn bracketed(after: &str) -> Option<(usize, usize)> {
    // Neither part runs over a line, so nothing beyond this line is looked at.
    let line = &after[..after.find('\n').unwrap_or(after.len())];
    let close = line.find("](")?;
    let end = line[close + 2..].find(')')?;
    Some((close, close + 2 + end + 1))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_preview() {
        assert_eq!(
            preview("Hello  **world**!\n\nSecond line", false),
            "Hello world! Second line"
        );
        assert_eq!(
            preview("# Title\n> quoted `code`", false),
            "Title quoted code"
        );
        assert_eq!(
            preview("look ![640x480, 12kb](/blob/abc) here", false),
            "look here"
        );
        assert_eq!(
            preview("see [the docs](https://example.com/a) now", false),
            "see the docs now"
        );
        assert_eq!(
            preview("@Maple check #tag1 and $TOKEN", false),
            "@Maple check #tag1 and $TOKEN"
        );
        assert_eq!(
            preview("read https://example.com/x?y=1 please", false),
            "read please"
        );
        // Nothing of a post is interpreted in a notification; markup stays text.
        assert_eq!(
            preview("<img src=x onerror=alert(1)>", false),
            "<img src=x onerror=alert(1)>"
        );
        assert_eq!(
            preview("5 > 3 and 2*3, ~10 min, ~~gone~~", false),
            "5 > 3 and 23, ~10 min, gone"
        );
        assert_eq!(
            preview("## Big\n### Bigger #not-a-heading", false),
            "Big Bigger #not-a-heading"
        );
        assert_eq!(preview("a\u{0007}b\tc", false), "a b c");
    }

    #[test]
    fn test_preview_without_words() {
        assert_eq!(preview("![640x480, 12kb](/blob/abc)", false), "Picture");
        assert_eq!(preview("![a](/blob/1)\n![b](/blob/2)", false), "Picture");
        assert_eq!(preview("https://youtu.be/abc123", false), "Video");
        assert_eq!(
            preview("https://www.youtube.com/watch?v=abc123", false),
            "Video"
        );
        assert_eq!(preview("https://example.com/page", false), "Link");
        assert_eq!(preview("", true), "Poll");
        assert_eq!(preview("![a](/blob/1)", true), "Poll");
        assert_eq!(preview("", false), "");
        assert_eq!(preview("**  **", false), "");
    }

    #[test]
    fn test_preview_length() {
        let cut = preview(&"é".repeat(500), false);
        assert_eq!(cut.chars().count(), PREVIEW_CHARS + 1);
        assert!(cut.ends_with('…'));
        let exact = "x".repeat(PREVIEW_CHARS);
        assert_eq!(preview(&exact, false), exact);
        // Unfinished markup is kept as words and never loops.
        assert_eq!(preview("![not a picture", false), "![not a picture");
        assert_eq!(preview("[not a link](", false), "[not a link](");
        assert_eq!(preview("![a\nb](c)", false), "![a b](c)");
    }

    // A long post costs no more than its beginning: the preview is the same as for the whole post.
    #[test]
    fn test_preview_of_long_posts() {
        let cut = |text: &str| {
            let start: String = text.chars().take(PREVIEW_CHARS).collect();
            format!("{}…", start.trim_end())
        };
        for sign in ["[", "![", "](", "[a](", "*[", "[\n"] {
            let body = sign.repeat(20_000);
            let line = body.split_whitespace().collect::<Vec<_>>().join(" ");
            let shown: String = line.chars().filter(|c| *c != '*').collect();
            assert_eq!(preview(&body, false), cut(&shown), "{}", sign);
        }
        let words = "word ".repeat(5_000);
        assert_eq!(preview(&words, false), cut(words.trim_end()));
        // Pictures first, words after them.
        let pictures = "![640x480, 12kb](/blob/abc)\n".repeat(2_000);
        assert_eq!(preview(&pictures, false), "Picture");
        assert_eq!(
            preview(&format!("{}the words", pictures), false),
            "the words"
        );
        // A link's words count like any others.
        let links = "[some words](https://example.com) ".repeat(2_000);
        assert_eq!(
            preview(&links, false),
            cut("some words ".repeat(2_000).trim_end())
        );
    }

    #[test]
    fn test_device_changes() {
        let (member, other) = (pr(250), pr(251));
        let hash = "ab".repeat(32);
        for _ in 0..DEVICE_CHANGES_AN_HOUR {
            assert_eq!(set_device(member, &hash, true, 0), Ok(()));
        }
        assert_eq!(
            set_device(member, &hash, false, HOUR - 1),
            Err("too many changes, try again in an hour".into())
        );
        assert!(!device_changes_left(member, HOUR - 1));
        assert!(device_changes_left(other, HOUR - 1));
        assert!(device_changes_left(member, HOUR));
        // Each member is counted alone, and the count starts again after an hour.
        assert_eq!(set_device(other, &hash, true, HOUR - 1), Ok(()));
        assert_eq!(set_device(member, &hash, false, HOUR), Ok(()));
        // What is not a device's hash is refused before it counts.
        assert!(set_device(other, "zz", true, 0).is_err());
        assert!(set_device(other, "", true, 0).is_err());
        assert_eq!(set_device(other, "", false, 0), Ok(()));
    }

    use crate::env::post::Post;
    use crate::env::tests::{create_user, pr};
    use crate::{mutate, STATE};

    // Events are collected exactly where the inbox gets its notification, so the same rules decide
    // who hears about what.
    #[test]
    fn test_events() {
        STATE.with(|cell| cell.replace(Default::default()));
        mutate(|state| {
            let first = create_user(state, pr(1));
            let second = create_user(state, pr(2));
            let third = create_user(state, pr(3));
            let name = |state: &crate::env::State, id| state.users.get(&id).unwrap().name.clone();
            let (second_name, third_name) = (name(state, second), name(state, third));
            take();

            let post =
                Post::create(state, "a post".into(), &[], pr(1), 0, None, None, None).unwrap();
            assert!(take().is_empty());

            // A reply: its author's name and its words go to the author of the post.
            let body = "nice **one**\n![1x1, 1kb](/blob/x)";
            let reply =
                Post::create(state, body.into(), &[], pr(2), 0, Some(post), None, None).unwrap();
            assert_eq!(
                take(),
                vec![Event {
                    to: pr(1),
                    kind: "reply".into(),
                    name: second_name.clone(),
                    text: "nice one".into(),
                    url: format!("/#/thread/{}", reply),
                    key: format!("reply-{}", reply),
                }]
            );

            // A mention
            let body = format!("hey @{} look", third_name);
            let mention =
                Post::create(state, body.clone(), &[], pr(2), 0, None, None, None).unwrap();
            let events = take();
            assert_eq!(events.len(), 1);
            assert_eq!(
                (
                    events[0].to,
                    events[0].kind.as_str(),
                    events[0].text.as_str()
                ),
                (pr(3), "mention", body.as_str())
            );
            assert_eq!(events[0].key, format!("mention-{}", mention));
            // A tap leads to the post itself, and to a comment in its thread.
            assert_eq!(events[0].url, format!("/#/post/{}", mention));
            let body = format!("@{} look here", third_name);
            let comment = Post::create(state, body, &[], pr(1), 0, Some(post), None, None).unwrap();
            let events = take();
            assert_eq!(events.len(), 1);
            assert_eq!(
                (events[0].kind.as_str(), events[0].url.as_str()),
                ("mention", format!("/#/thread/{}", comment).as_str())
            );

            // A reply that mentions the author of the post as well is one event, not two.
            let body = format!("@{} thanks", name(state, first));
            Post::create(state, body, &[], pr(2), 0, Some(post), None, None).unwrap();
            let events = take();
            assert_eq!(events.len(), 1);
            assert_eq!(events[0].kind, "reply");

            // Nobody hears about their own reply.
            Post::create(
                state,
                "me again".into(),
                &[],
                pr(1),
                0,
                Some(post),
                None,
                None,
            )
            .unwrap();
            assert!(take().iter().all(|event| event.to != pr(1)));

            // A proposal's post reaches the inbox only: its methods hand nothing over.
            let body = format!("@{} a proposal", name(state, first));
            let extension = Some(crate::env::post::Extension::Proposal(0));
            Post::create(state, body, &[], pr(2), 0, None, None, extension).unwrap();
            assert!(take().is_empty());

            // A follow has no text.
            assert!(state.toggle_following_user(pr(2), first));
            assert_eq!(
                take(),
                vec![Event {
                    to: pr(1),
                    kind: "follow".into(),
                    name: second_name.clone(),
                    text: "".into(),
                    url: format!("/#/user/{}", second_name),
                    key: format!("follow-{}", second),
                }]
            );
            // Unfollowing, and following again shortly after, is not announced.
            assert!(!state.toggle_following_user(pr(2), first));
            assert!(state.toggle_following_user(pr(2), first));
            assert!(take().is_empty());

            // A blocked member reaches neither the inbox nor a device.
            state.users.get_mut(&first).unwrap().toggle_blacklist(third);
            let inbox = state.users.get(&first).unwrap().notifications.len();
            assert!(
                Post::create(state, "hello".into(), &[], pr(3), 0, Some(post), None, None).is_err()
            );
            let body = format!("@{} hello", name(state, first));
            Post::create(state, body, &[], pr(3), 0, None, None, None).unwrap();
            assert!(state.toggle_following_user(pr(3), first));
            assert!(take().is_empty());
            assert_eq!(state.users.get(&first).unwrap().notifications.len(), inbox);
        });
    }

    #[test]
    fn test_devices() {
        let member = Principal::from_slice(&[1; 29]);
        let hash = "ab".repeat(32);
        assert_eq!(set_device(member, &hash, true, 0), Ok(()));
        assert_eq!(set_device(member, &hash, false, 0), Ok(()));
        assert_eq!(set_device(member, "", false, 0), Ok(()));
        assert!(set_device(member, "", true, 0).is_err());
        assert!(set_device(member, "abcd", true, 0).is_err());
        assert!(set_device(member, &"zz".repeat(32), true, 0).is_err());
        assert!(set_device(member, &"ab".repeat(33), false, 0).is_err());
    }
}
