// SPDX-License-Identifier: Apache-2.0
//! Mailbox semantics over `envelope::Message` (spec §7.2–7.5).
//!
//! Real time (spec §7.5): a `SUBSCRIBE` deposits SURBs for a mailbox, in
//! the stock of its subscriber token if it carries one (E25). Each accepted
//! `PUT` then consumes one SURB of every stock to push the blob (`PUSH`), or
//! a `NOTIFY{pending}` when the blob does not fit a Small reply. The blob stays
//! stored until it is acknowledged: a lost push costs nothing but latency.
//!
//! Every failure is **silent**: a request with a bad signature, a replayed
//! nonce, an expired timestamp or a full mailbox gets no answer at all, so a
//! stranger cannot probe whether a mailbox exists (spec §8).

use std::collections::{HashMap, VecDeque};

use harpochat_core::envelope::{self, Message, StoredBlob};
use harpochat_core::hash::h;
use harpochat_core::link::SizeClass;
use harpochat_core::mailbox::{verify_put, verify_read, READ_SKEW_SECS};
use harpochat_core::sphinx::{max_message_len, surb_len};

use crate::config::Limits;
use crate::store::{MailboxStore, SeenCache};

/// How long PUT nonces are remembered (PUT carries no timestamp; Sphinx
/// replay tags cover older replays).
pub const PUT_NONCE_WINDOW_SECS: u64 = 86_400;
const NONCE_CACHE_ENTRIES: usize = 200_000;
/// Subscription SURBs kept per mailbox in its anonymous stock (spec §13:
/// a stock of ~10).
pub const MAX_SURBS_PER_BOX: usize = 32;
/// Subscriber tokens per mailbox (E25: a shared mailbox, 30 members).
pub const MAX_SUBSCRIBERS_PER_BOX: usize = 32;
/// SURBs kept per subscriber token (E25).
pub const MAX_SURBS_PER_SUBSCRIBER: usize = 4;
/// Subscription SURBs kept by the node (≈ 40 MiB at most).
pub const MAX_SURBS_TOTAL: usize = 100_000;
/// Longest subscription; the phone renews it.
pub const MAX_SUBSCRIBE_SECS: u64 = 86_400;

/// One SURB stock, oldest first.
type Stock = VecDeque<(Vec<u8>, u64)>;

/// SURB stocks deposited by SUBSCRIBE. Each mailbox has an anonymous stock
/// (SUBSCRIBE without a token) and one stock per subscriber token (E25).
/// A PUT pushes through one SURB of every stock.
#[derive(Default)]
struct Subscriptions {
    by_box: HashMap<[u8; 32], HashMap<Option<[u8; 16]>, Stock>>,
    total: usize,
}

impl Subscriptions {
    /// Add SURBs to the stock of `token`. A full stock evicts its oldest
    /// SURBs: the newest are the likeliest to reach the phone's current
    /// link (a phone that reconnects gets a new inbox, so its older SURBs
    /// lead nowhere). A new token beyond [`MAX_SUBSCRIBERS_PER_BOX`], or
    /// SURBs past the node-wide cap, are dropped silently.
    fn add(
        &mut self,
        mailbox_id: [u8; 32],
        token: Option<[u8; 16]>,
        surbs: Vec<Vec<u8>>,
        until: u64,
    ) {
        let stocks = self.by_box.entry(mailbox_id).or_default();
        let tokens = stocks.keys().filter(|k| k.is_some()).count();
        if token.is_some() && !stocks.contains_key(&token) && tokens >= MAX_SUBSCRIBERS_PER_BOX {
            if stocks.is_empty() {
                self.by_box.remove(&mailbox_id);
            }
            return;
        }
        let cap = if token.is_some() {
            MAX_SURBS_PER_SUBSCRIBER
        } else {
            MAX_SURBS_PER_BOX
        };
        let q = stocks.entry(token).or_default();
        for surb in surbs {
            if q.len() >= cap {
                q.pop_front();
                self.total -= 1;
            }
            if self.total >= MAX_SURBS_TOTAL {
                break;
            }
            q.push_back((surb, until));
            self.total += 1;
        }
        if q.is_empty() {
            stocks.remove(&token);
        }
        if stocks.is_empty() {
            self.by_box.remove(&mailbox_id);
        }
    }

    /// Drop the stock of `token` (an unsubscribe).
    fn remove(&mut self, mailbox_id: &[u8; 32], token: Option<[u8; 16]>) {
        let Some(stocks) = self.by_box.get_mut(mailbox_id) else {
            return;
        };
        if let Some(q) = stocks.remove(&token) {
            self.total -= q.len();
        }
        if stocks.is_empty() {
            self.by_box.remove(mailbox_id);
        }
    }

    fn has(&self, mailbox_id: &[u8; 32]) -> bool {
        self.by_box.contains_key(mailbox_id)
    }

    /// The newest SURB still valid at `now` of every stock of the mailbox
    /// (last in, first used), one per subscriber.
    fn take_each(&mut self, mailbox_id: &[u8; 32], now: u64) -> Vec<Vec<u8>> {
        let Some(stocks) = self.by_box.get_mut(mailbox_id) else {
            return Vec::new();
        };
        let mut found = Vec::new();
        for q in stocks.values_mut() {
            while let Some((surb, until)) = q.pop_back() {
                self.total -= 1;
                if until > now {
                    found.push(surb);
                    break;
                }
            }
        }
        stocks.retain(|_, q| !q.is_empty());
        if stocks.is_empty() {
            self.by_box.remove(mailbox_id);
        }
        found
    }

    fn sweep(&mut self, now: u64) {
        let mut removed = 0;
        self.by_box.retain(|_, stocks| {
            stocks.retain(|_, q| {
                let before = q.len();
                q.retain(|(_, until)| *until > now);
                removed += before - q.len();
                !q.is_empty()
            });
            !stocks.is_empty()
        });
        self.total -= removed;
    }

    fn count(&self, mailbox_id: &[u8; 32]) -> usize {
        self.by_box
            .get(mailbox_id)
            .map_or(0, |stocks| stocks.values().map(VecDeque::len).sum())
    }
}

/// A reply to send back through a SURB.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    /// Serialized SURB to use.
    pub surb: Vec<u8>,
    /// Encoded envelope to send.
    pub message: Vec<u8>,
    /// Sent through a subscription (PUSH or NOTIFY), not a FETCH.
    pub push: bool,
    /// Packet class of the reply: `Large` for a blob that does not fit a
    /// `Small` FETCH reply (E27), `Small` otherwise.
    pub class: SizeClass,
}

/// The mailbox role of a node.
pub struct MailboxService {
    store: MailboxStore,
    put_nonces: SeenCache,
    read_nonces: SeenCache,
    subs: Subscriptions,
}

impl MailboxService {
    /// Empty service.
    pub fn new(limits: &Limits) -> Self {
        Self {
            store: MailboxStore::new(limits),
            put_nonces: SeenCache::new(PUT_NONCE_WINDOW_SECS, NONCE_CACHE_ENTRIES),
            read_nonces: SeenCache::new(2 * READ_SKEW_SECS, NONCE_CACHE_ENTRIES),
            subs: Subscriptions::default(),
        }
    }

    /// Drop expired blobs and expired subscription SURBs.
    pub fn sweep(&mut self, now: u64) {
        self.store.sweep(now);
        self.subs.sweep(now);
    }

    /// Subscription SURBs held for `mailbox_id` (tests, status).
    pub fn subscribed_surbs(&self, mailbox_id: &[u8; 32]) -> usize {
        self.subs.count(mailbox_id)
    }

    fn authorised_read(
        &mut self,
        mailbox_id: &[u8; 32],
        bound: Option<(harpochat_core::mailbox::ReadOp, Vec<u8>)>,
        read_auth: &harpochat_core::mailbox::ReadAuth,
        now: u64,
    ) -> bool {
        let Some((op, bound)) = bound else {
            return false;
        };
        verify_read(mailbox_id, op, &bound, read_auth, now).is_ok()
            && self
                .read_nonces
                .insert_new(h(&[mailbox_id, &read_auth.nonce]), now)
    }

    /// PUSH the new blob to every subscriber, or NOTIFY when it does not
    /// fit a Small reply.
    fn push(&mut self, mailbox_id: [u8; 32], stored: StoredBlob, now: u64) -> Vec<Reply> {
        let surbs = self.subs.take_each(&mailbox_id, now);
        if surbs.is_empty() {
            return Vec::new();
        }
        let push = envelope::encode(&Message::Push {
            mailbox_id,
            blobs: vec![stored],
        });
        let message = if push.len() <= max_message_len(SizeClass::Small) {
            push
        } else {
            let pending = self.store.pending(&mailbox_id, now);
            envelope::encode(&Message::Notify {
                mailbox_id,
                pending: u16::try_from(pending).unwrap_or(u16::MAX),
            })
        };
        surbs
            .into_iter()
            .map(|surb| Reply {
                surb,
                message: message.clone(),
                push: true,
                class: SizeClass::Small,
            })
            .collect()
    }

    /// Access to the store (sweeping, counters).
    pub fn store_mut(&mut self) -> &mut MailboxStore {
        &mut self.store
    }

    /// Process one decoded message; returns the replies to send.
    pub fn handle(&mut self, msg: Message, now: u64) -> Vec<Reply> {
        let bound = envelope::read_bound(&msg);
        match msg {
            Message::Put {
                mailbox_id,
                write_auth,
                blob,
            } => {
                if verify_put(&mailbox_id, &blob, &write_auth).is_err()
                    || !self
                        .put_nonces
                        .insert_new(h(&[&mailbox_id, &write_auth.nonce]), now)
                {
                    return Vec::new();
                }
                let copy = self.subs.has(&mailbox_id).then(|| blob.clone());
                match (self.store.put(mailbox_id, blob, now), copy) {
                    (Ok(id), Some(blob)) => self.push(mailbox_id, StoredBlob { id, blob }, now),
                    _ => Vec::new(),
                }
            }
            Message::Fetch {
                mailbox_id,
                read_auth,
                max,
                surbs,
                after,
                head,
            } => {
                // Fixed-length SURBs only: this keeps the signed bound
                // unambiguous now that `after` and `head` may follow them.
                if !surbs.iter().all(|s| s.len() == surb_len())
                    || !self.authorised_read(&mailbox_id, bound, &read_auth, now)
                {
                    return Vec::new();
                }
                self.fetch_replies(&mailbox_id, max as usize, after, head, surbs, now)
            }
            Message::Ack {
                mailbox_id,
                read_auth,
                blob_ids,
            } => {
                if self.authorised_read(&mailbox_id, bound, &read_auth, now) {
                    self.store.ack(&mailbox_id, &blob_ids);
                }
                Vec::new()
            }
            Message::Subscribe {
                mailbox_id,
                read_auth,
                surbs,
                until,
                subscriber,
            } => {
                if !self.authorised_read(&mailbox_id, bound, &read_auth, now) {
                    return Vec::new();
                }
                if until <= now {
                    self.subs.remove(&mailbox_id, subscriber);
                } else if surbs.iter().all(|s| s.len() == surb_len()) {
                    let until = until.min(now.saturating_add(MAX_SUBSCRIBE_SECS));
                    self.subs.add(mailbox_id, subscriber, surbs, until);
                }
                Vec::new()
            }
            // Cover traffic is discarded; replies (FETCH_RESPONSE, PUSH,
            // NOTIFY) are never addressed to a mailbox.
            _ => Vec::new(),
        }
    }

    fn fetch_replies(
        &self,
        mailbox_id: &[u8; 32],
        max: usize,
        after: Option<[u8; 16]>,
        head: Option<u8>,
        surbs: Vec<Vec<u8>>,
        now: u64,
    ) -> Vec<Reply> {
        let fits = |blobs: &[StoredBlob], class: SizeClass| {
            blobs.len() <= envelope::MAX_BLOBS
                && envelope::encode(&Message::FetchResponse {
                    blobs: blobs.to_vec(),
                    more: true,
                })
                .len()
                    <= max_message_len(class)
        };
        let mut found = self.store.fetch(mailbox_id, max, after, now);
        if let Some(n) = head {
            found
                .iter_mut()
                .for_each(|b| b.blob.truncate(usize::from(n)));
            return Self::head_replies(&found, surbs, fits);
        }
        let mut queue = found.into_iter().peekable();
        let mut replies = Vec::new();
        for surb in surbs {
            let mut batch: Vec<StoredBlob> = Vec::new();
            let mut class = SizeClass::Small;
            while let Some(next) = queue.peek() {
                if !fits(std::slice::from_ref(next), SizeClass::Small) {
                    // E27: a blob too large for a Small reply goes alone in
                    // a Large one, through the next SURB if this one
                    // already carries Small blobs.
                    if batch.is_empty() {
                        let big = queue.next().expect("peeked");
                        if fits(std::slice::from_ref(&big), SizeClass::Large) {
                            batch.push(big);
                            class = SizeClass::Large;
                        } else {
                            continue;
                        }
                    }
                    break;
                }
                batch.push(next.clone());
                if !fits(&batch, SizeClass::Small) {
                    batch.pop();
                    break;
                }
                queue.next();
            }
            let more = queue.peek().is_some();
            replies.push(Reply {
                surb,
                message: envelope::encode(&Message::FetchResponse { blobs: batch, more }),
                push: false,
                class,
            });
            if !more {
                break;
            }
        }
        replies
    }

    /// E28: blob heads, as many per reply as fit (at most
    /// [`envelope::MAX_BLOBS`]), in a Small reply when they fit one,
    /// otherwise in a Large one.
    fn head_replies(
        found: &[StoredBlob],
        surbs: Vec<Vec<u8>>,
        fits: impl Fn(&[StoredBlob], SizeClass) -> bool,
    ) -> Vec<Reply> {
        let mut rest = found;
        let mut replies = Vec::new();
        for surb in surbs {
            let mut n = rest.len().min(envelope::MAX_BLOBS);
            let class = if fits(&rest[..n], SizeClass::Small) {
                SizeClass::Small
            } else {
                SizeClass::Large
            };
            while n > 0 && !fits(&rest[..n], class) {
                n -= 1;
            }
            let (batch, tail) = rest.split_at(n);
            rest = tail;
            replies.push(Reply {
                surb,
                message: envelope::encode(&Message::FetchResponse {
                    blobs: batch.to_vec(),
                    more: !rest.is_empty(),
                }),
                push: false,
                class,
            });
            if rest.is_empty() || n == 0 {
                break;
            }
        }
        replies
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use harpochat_core::mailbox::{sign_put, sign_read, MailboxKeys, ReadOp};

    const NOW: u64 = 1_800_000_000;

    fn keys() -> MailboxKeys {
        MailboxKeys::derive(&[0x11; 32], harpochat_core::mailbox::epoch_of(NOW))
    }

    fn put(k: &MailboxKeys, blob: &[u8], nonce: u8) -> Message {
        Message::Put {
            mailbox_id: k.mailbox_id(),
            write_auth: sign_put(k, blob, [nonce; 16]),
            blob: blob.to_vec(),
        }
    }

    fn fetch(k: &MailboxKeys, signer: &MailboxKeys, surbs: usize, nonce: u8, ts: u64) -> Message {
        fetch_after(k, signer, surbs, nonce, ts, None)
    }

    fn fetch_after(
        k: &MailboxKeys,
        signer: &MailboxKeys,
        surbs: usize,
        nonce: u8,
        ts: u64,
        after: Option<[u8; 16]>,
    ) -> Message {
        fetch_with(k, signer, surbs, nonce, ts, after, None, 64)
    }

    #[allow(clippy::too_many_arguments)]
    fn fetch_with(
        k: &MailboxKeys,
        signer: &MailboxKeys,
        surbs: usize,
        nonce: u8,
        ts: u64,
        after: Option<[u8; 16]>,
        head: Option<u8>,
        max: u16,
    ) -> Message {
        let unsigned = Message::Fetch {
            mailbox_id: k.mailbox_id(),
            read_auth: sign_read(signer, ReadOp::Fetch, b"", ts, [0; 16]),
            max,
            surbs: vec![vec![0x5C; surb_len()]; surbs],
            after,
            head,
        };
        let (op, bound) = envelope::read_bound(&unsigned).unwrap();
        let Message::Fetch {
            mailbox_id,
            max,
            surbs,
            ..
        } = unsigned
        else {
            unreachable!()
        };
        let mut read_auth = sign_read(signer, op, &bound, ts, [nonce; 16]);
        // Keep the requested mailbox's public keys so the id matches; only the
        // signature (by `signer`) is under test.
        read_auth.write_pub = k.write.public();
        read_auth.read_pub = k.read.public();
        Message::Fetch {
            mailbox_id,
            read_auth,
            max,
            surbs,
            after,
            head,
        }
    }

    fn blobs_of(r: &Reply) -> (Vec<Vec<u8>>, bool) {
        match envelope::decode(&r.message).unwrap() {
            Message::FetchResponse { blobs, more } => {
                (blobs.into_iter().map(|b| b.blob).collect(), more)
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn put_then_fetch_returns_blob() {
        let mut s = MailboxService::new(&Limits::default());
        let k = keys();
        assert!(s.handle(put(&k, b"ct", 1), NOW).is_empty());
        let r = s.handle(fetch(&k, &k, 1, 2, NOW), NOW);
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].surb, vec![0x5C; surb_len()]);
        assert_eq!(blobs_of(&r[0]), (vec![b"ct".to_vec()], false));
    }

    #[test]
    fn fetch_with_wrong_read_key_is_silent() {
        let mut s = MailboxService::new(&Limits::default());
        let k = keys();
        s.handle(put(&k, b"ct", 1), NOW);
        let stranger = MailboxKeys::derive(&[0x99; 32], 1);
        assert!(s.handle(fetch(&k, &stranger, 1, 2, NOW), NOW).is_empty());
    }

    #[test]
    fn put_with_foreign_write_key_is_silent() {
        let mut s = MailboxService::new(&Limits::default());
        let k = keys();
        let other = MailboxKeys::derive(&[0x22; 32], 1);
        let Message::Put { write_auth, .. } = put(&other, b"spam", 1) else {
            unreachable!()
        };
        s.handle(
            Message::Put {
                mailbox_id: k.mailbox_id(),
                write_auth,
                blob: b"spam".to_vec(),
            },
            NOW,
        );
        let r = s.handle(fetch(&k, &k, 1, 2, NOW), NOW);
        assert_eq!(blobs_of(&r[0]).0.len(), 0);
    }

    #[test]
    fn replayed_put_stored_once() {
        let mut s = MailboxService::new(&Limits::default());
        let k = keys();
        let p = put(&k, b"ct", 1);
        s.handle(p.clone(), NOW);
        s.handle(p, NOW + 5);
        let r = s.handle(fetch(&k, &k, 1, 2, NOW), NOW);
        assert_eq!(blobs_of(&r[0]).0.len(), 1);
    }

    #[test]
    fn replayed_fetch_is_silent() {
        let mut s = MailboxService::new(&Limits::default());
        let k = keys();
        s.handle(put(&k, b"ct", 1), NOW);
        let f = fetch(&k, &k, 1, 2, NOW);
        assert_eq!(s.handle(f.clone(), NOW).len(), 1);
        assert!(s.handle(f, NOW + 1).is_empty());
    }

    #[test]
    fn fetch_splits_across_surbs() {
        let mut s = MailboxService::new(&Limits::default());
        let k = keys();
        for i in 0..3u8 {
            s.handle(put(&k, &[i; 700], 10 + i), NOW);
        }
        let r = s.handle(fetch(&k, &k, 2, 2, NOW), NOW);
        assert_eq!(r.len(), 2);
        let (first, more1) = blobs_of(&r[0]);
        let (second, more2) = blobs_of(&r[1]);
        assert!(more1);
        assert_eq!(first.len() + second.len(), 3);
        assert!(!more2);
        for reply in &r {
            assert!(reply.message.len() <= max_message_len(SizeClass::Small));
        }
    }

    #[test]
    fn more_set_when_surbs_run_out() {
        let mut s = MailboxService::new(&Limits::default());
        let k = keys();
        for i in 0..3u8 {
            s.handle(put(&k, &[i; 700], 10 + i), NOW);
        }
        let r = s.handle(fetch(&k, &k, 1, 2, NOW), NOW);
        assert_eq!(r.len(), 1);
        assert!(blobs_of(&r[0]).1);
    }

    #[test]
    fn ack_removes() {
        let mut s = MailboxService::new(&Limits::default());
        let k = keys();
        s.handle(put(&k, b"ct", 1), NOW);
        let r = s.handle(fetch(&k, &k, 1, 2, NOW), NOW);
        let Message::FetchResponse { blobs, .. } = envelope::decode(&r[0].message).unwrap() else {
            unreachable!()
        };
        let unsigned = Message::Ack {
            mailbox_id: k.mailbox_id(),
            read_auth: sign_read(&k, ReadOp::Ack, b"", NOW, [0; 16]),
            blob_ids: vec![blobs[0].id],
        };
        let (op, bound) = envelope::read_bound(&unsigned).unwrap();
        s.handle(
            Message::Ack {
                mailbox_id: k.mailbox_id(),
                read_auth: sign_read(&k, op, &bound, NOW, [3; 16]),
                blob_ids: vec![blobs[0].id],
            },
            NOW,
        );
        let r = s.handle(fetch(&k, &k, 1, 4, NOW), NOW);
        assert!(blobs_of(&r[0]).0.is_empty());
    }

    #[test]
    fn expired_read_auth_is_silent() {
        let mut s = MailboxService::new(&Limits::default());
        let k = keys();
        s.handle(put(&k, b"ct", 1), NOW);
        assert!(s.handle(fetch(&k, &k, 1, 2, NOW - 3_600), NOW).is_empty());
    }

    fn subscribe(
        k: &MailboxKeys,
        signer: &MailboxKeys,
        surbs: Vec<Vec<u8>>,
        until: u64,
        nonce: u8,
    ) -> Message {
        subscribe_as(k, signer, surbs, until, nonce, None)
    }

    fn subscribe_as(
        k: &MailboxKeys,
        signer: &MailboxKeys,
        surbs: Vec<Vec<u8>>,
        until: u64,
        nonce: u8,
        subscriber: Option<[u8; 16]>,
    ) -> Message {
        let unsigned = Message::Subscribe {
            mailbox_id: k.mailbox_id(),
            read_auth: sign_read(signer, ReadOp::Subscribe, b"", NOW, [0; 16]),
            surbs: surbs.clone(),
            until,
            subscriber,
        };
        let (op, bound) = envelope::read_bound(&unsigned).unwrap();
        let mut read_auth = sign_read(signer, op, &bound, NOW, [nonce; 16]);
        read_auth.write_pub = k.write.public();
        read_auth.read_pub = k.read.public();
        Message::Subscribe {
            mailbox_id: k.mailbox_id(),
            read_auth,
            surbs,
            until,
            subscriber,
        }
    }

    fn surbs(n: usize, tag: u8) -> Vec<Vec<u8>> {
        (0..n)
            .map(|i| vec![tag.wrapping_add(i as u8); surb_len()])
            .collect()
    }

    #[test]
    fn subscribe_then_put_pushes() {
        let mut s = MailboxService::new(&Limits::default());
        let k = keys();
        assert!(s
            .handle(subscribe(&k, &k, surbs(1, 0x40), NOW + 600, 9), NOW)
            .is_empty());
        let r = s.handle(put(&k, b"hello", 1), NOW);
        assert_eq!(r.len(), 1);
        assert!(r[0].push);
        assert_eq!(r[0].surb, vec![0x40; surb_len()]);
        let Message::Push { mailbox_id, blobs } = envelope::decode(&r[0].message).unwrap() else {
            panic!("expected PUSH")
        };
        assert_eq!(mailbox_id, k.mailbox_id());
        assert_eq!(blobs[0].blob, b"hello");
        assert!(r[0].message.len() <= max_message_len(SizeClass::Small));
        // The blob stays until acknowledged: a FETCH still returns it, with the same id.
        let f = s.handle(fetch(&k, &k, 1, 2, NOW), NOW);
        let Message::FetchResponse { blobs: fetched, .. } =
            envelope::decode(&f[0].message).unwrap()
        else {
            unreachable!()
        };
        assert_eq!(fetched[0].id, blobs[0].id);
    }

    #[test]
    fn push_consumes_one_surb_each() {
        let mut s = MailboxService::new(&Limits::default());
        let k = keys();
        s.handle(subscribe(&k, &k, surbs(2, 0x40), NOW + 600, 9), NOW);
        assert_eq!(s.subscribed_surbs(&k.mailbox_id()), 2);
        let used: Vec<Vec<u8>> = (0..3u8)
            .flat_map(|i| s.handle(put(&k, b"m", 20 + i), NOW))
            .map(|r| r.surb)
            .collect();
        // Newest first.
        assert_eq!(used, surbs(2, 0x40).into_iter().rev().collect::<Vec<_>>());
        assert_eq!(s.subscribed_surbs(&k.mailbox_id()), 0);
    }

    #[test]
    fn full_stock_keeps_the_newest_surbs() {
        let mut s = MailboxService::new(&Limits::default());
        let k = keys();
        // An old link's SURBs fill the stock, then the phone reconnects.
        for i in 0..11u8 {
            s.handle(subscribe(&k, &k, surbs(3, 0x10 + i), NOW + 600, i), NOW);
        }
        assert_eq!(s.subscribed_surbs(&k.mailbox_id()), MAX_SURBS_PER_BOX);
        s.handle(subscribe(&k, &k, surbs(3, 0x7E), NOW + 600, 99), NOW);
        assert_eq!(s.subscribed_surbs(&k.mailbox_id()), MAX_SURBS_PER_BOX);
        let r = s.handle(put(&k, b"m", 50), NOW);
        assert_eq!(r[0].surb, surbs(3, 0x7E)[2], "the newest SURB is used");
    }

    #[test]
    fn large_blob_notifies() {
        let mut s = MailboxService::new(&Limits::default());
        let k = keys();
        s.handle(subscribe(&k, &k, surbs(1, 0x40), NOW + 600, 9), NOW);
        let big = vec![7u8; max_message_len(SizeClass::Small)];
        let r = s.handle(put(&k, &big, 1), NOW);
        assert_eq!(r.len(), 1);
        assert_eq!(
            envelope::decode(&r[0].message).unwrap(),
            Message::Notify {
                mailbox_id: k.mailbox_id(),
                pending: 1
            }
        );
    }

    #[test]
    fn subscribe_rejections_are_silent() {
        let mut s = MailboxService::new(&Limits::default());
        let k = keys();
        let stranger = MailboxKeys::derive(&[0x99; 32], 1);
        // Wrong read key.
        s.handle(subscribe(&k, &stranger, surbs(1, 1), NOW + 600, 1), NOW);
        assert_eq!(s.subscribed_surbs(&k.mailbox_id()), 0);
        // Replay of an accepted SUBSCRIBE adds nothing.
        let sub = subscribe(&k, &k, surbs(1, 2), NOW + 600, 2);
        s.handle(sub.clone(), NOW);
        s.handle(sub, NOW + 1);
        assert_eq!(s.subscribed_surbs(&k.mailbox_id()), 1);
        // SURBs of the wrong size are refused as a whole.
        s.handle(subscribe(&k, &k, vec![vec![0; 8]], NOW + 600, 3), NOW);
        assert_eq!(s.subscribed_surbs(&k.mailbox_id()), 1);
        // The stock is capped.
        for i in 0..20u8 {
            s.handle(subscribe(&k, &k, surbs(3, i), NOW + 600, 10 + i), NOW);
        }
        assert_eq!(s.subscribed_surbs(&k.mailbox_id()), MAX_SURBS_PER_BOX);
    }

    #[test]
    fn unsubscribe_with_past_until() {
        let mut s = MailboxService::new(&Limits::default());
        let k = keys();
        s.handle(subscribe(&k, &k, surbs(3, 1), NOW + 600, 1), NOW);
        s.handle(subscribe(&k, &k, vec![], NOW, 2), NOW);
        assert_eq!(s.subscribed_surbs(&k.mailbox_id()), 0);
        assert!(s.handle(put(&k, b"m", 3), NOW).is_empty());
    }

    #[test]
    fn expired_surbs_swept_and_never_used() {
        let mut s = MailboxService::new(&Limits::default());
        let k = keys();
        // `until` is clamped to one day.
        s.handle(subscribe(&k, &k, surbs(1, 1), u64::MAX, 1), NOW);
        assert!(s
            .handle(put(&k, b"late", 2), NOW + MAX_SUBSCRIBE_SECS + 1)
            .is_empty());
        s.handle(subscribe(&k, &k, surbs(2, 5), NOW + 10, 3), NOW);
        s.sweep(NOW + 11);
        assert_eq!(s.subscribed_surbs(&k.mailbox_id()), 0);
    }

    #[test]
    fn rejected_put_pushes_nothing() {
        let mut s = MailboxService::new(&Limits::default());
        let k = keys();
        s.handle(subscribe(&k, &k, surbs(2, 1), NOW + 600, 1), NOW);
        let p = put(&k, b"m", 7);
        assert_eq!(s.handle(p.clone(), NOW).len(), 1);
        // Replayed PUT: not stored again, no push, SURB kept.
        assert!(s.handle(p, NOW).is_empty());
        assert_eq!(s.subscribed_surbs(&k.mailbox_id()), 1);
    }

    fn ids_of(r: &Reply) -> Vec<[u8; 16]> {
        match envelope::decode(&r.message).unwrap() {
            Message::FetchResponse { blobs, .. } | Message::Push { blobs, .. } => {
                blobs.into_iter().map(|b| b.id).collect()
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn each_subscriber_token_gets_its_own_push() {
        let mut s = MailboxService::new(&Limits::default());
        let k = keys();
        s.handle(
            subscribe_as(&k, &k, surbs(2, 0x10), NOW + 600, 1, Some([1; 16])),
            NOW,
        );
        s.handle(
            subscribe_as(&k, &k, surbs(2, 0x20), NOW + 600, 2, Some([2; 16])),
            NOW,
        );
        s.handle(subscribe(&k, &k, surbs(1, 0x30), NOW + 600, 3), NOW);
        assert_eq!(s.subscribed_surbs(&k.mailbox_id()), 5);
        let r = s.handle(put(&k, b"to the group", 4), NOW);
        let mut used: Vec<Vec<u8>> = r.iter().map(|x| x.surb.clone()).collect();
        used.sort();
        // The newest SURB of each stock: both tokens and the anonymous stock.
        assert_eq!(
            used,
            vec![
                vec![0x11; surb_len()],
                vec![0x21; surb_len()],
                vec![0x30; surb_len()]
            ]
        );
        assert!(r.iter().all(|x| x.push && x.message == r[0].message));
        assert_eq!(s.subscribed_surbs(&k.mailbox_id()), 2);
        // Next PUT: the anonymous stock is empty, the tokens still have one.
        assert_eq!(s.handle(put(&k, b"again", 5), NOW).len(), 2);
        assert!(s.handle(put(&k, b"none left", 6), NOW).is_empty());
    }

    #[test]
    fn subscriber_stocks_are_bounded() {
        let mut s = MailboxService::new(&Limits::default());
        let k = keys();
        // A token keeps its newest SURBs only.
        s.handle(
            subscribe_as(&k, &k, surbs(10, 0x10), NOW + 600, 1, Some([1; 16])),
            NOW,
        );
        assert_eq!(
            s.subscribed_surbs(&k.mailbox_id()),
            MAX_SURBS_PER_SUBSCRIBER
        );
        let r = s.handle(put(&k, b"x", 2), NOW);
        assert_eq!(r[0].surb, vec![0x19; surb_len()]);
        // Tokens beyond the per-mailbox limit are ignored.
        for t in 2..=(MAX_SUBSCRIBERS_PER_BOX as u8 + 5) {
            s.handle(
                subscribe_as(&k, &k, surbs(1, t), NOW + 600, t + 10, Some([t; 16])),
                NOW,
            );
        }
        let r = s.handle(put(&k, b"y", 3), NOW);
        assert_eq!(r.len(), MAX_SUBSCRIBERS_PER_BOX);
    }

    #[test]
    fn unsubscribe_drops_only_that_token() {
        let mut s = MailboxService::new(&Limits::default());
        let k = keys();
        s.handle(
            subscribe_as(&k, &k, surbs(2, 0x10), NOW + 600, 1, Some([1; 16])),
            NOW,
        );
        s.handle(
            subscribe_as(&k, &k, surbs(2, 0x20), NOW + 600, 2, Some([2; 16])),
            NOW,
        );
        s.handle(subscribe_as(&k, &k, vec![], NOW - 1, 3, Some([1; 16])), NOW);
        assert_eq!(s.subscribed_surbs(&k.mailbox_id()), 2);
        let r = s.handle(put(&k, b"x", 4), NOW);
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].surb, vec![0x21; surb_len()]);
    }

    #[test]
    fn fetch_after_returns_only_newer_blobs() {
        let mut s = MailboxService::new(&Limits::default());
        let k = keys();
        for (i, b) in [b"one", b"two", b"thr"].iter().enumerate() {
            s.handle(put(&k, *b, i as u8 + 1), NOW);
        }
        let all = ids_of(&s.handle(fetch(&k, &k, 1, 10, NOW), NOW)[0]);
        assert_eq!(all.len(), 3);
        let r = s.handle(fetch_after(&k, &k, 1, 11, NOW, Some(all[0])), NOW);
        assert_eq!(blobs_of(&r[0]).0, vec![b"two".to_vec(), b"thr".to_vec()]);
        let r = s.handle(fetch_after(&k, &k, 1, 12, NOW, Some(all[2])), NOW);
        assert_eq!(blobs_of(&r[0]), (vec![], false));
        // An id no longer held (expired, acknowledged): from the oldest.
        let r = s.handle(fetch_after(&k, &k, 1, 13, NOW, Some([0xEE; 16])), NOW);
        assert_eq!(ids_of(&r[0]), all);
    }

    #[test]
    fn signature_covers_after_and_subscriber() {
        let mut s = MailboxService::new(&Limits::default());
        let k = keys();
        s.handle(put(&k, b"one", 1), NOW);
        s.handle(put(&k, b"two", 2), NOW);
        let first = ids_of(&s.handle(fetch(&k, &k, 1, 10, NOW), NOW)[0])[0];
        // `after` added to a FETCH signed without it: silent.
        let Message::Fetch {
            mailbox_id,
            read_auth,
            max,
            surbs: sb,
            ..
        } = fetch(&k, &k, 1, 11, NOW)
        else {
            unreachable!()
        };
        let forged = Message::Fetch {
            mailbox_id,
            read_auth,
            max,
            surbs: sb,
            after: Some(first),
            head: None,
        };
        assert!(s.handle(forged, NOW).is_empty());
        // A token swapped on a signed SUBSCRIBE: silent, nothing stored.
        let Message::Subscribe {
            mailbox_id,
            read_auth,
            surbs: sb,
            until,
            ..
        } = subscribe_as(&k, &k, surbs(1, 0x10), NOW + 600, 12, Some([1; 16]))
        else {
            unreachable!()
        };
        let forged = Message::Subscribe {
            mailbox_id,
            read_auth,
            surbs: sb,
            until,
            subscriber: Some([2; 16]),
        };
        s.handle(forged, NOW);
        assert_eq!(s.subscribed_surbs(&k.mailbox_id()), 0);
    }

    #[test]
    fn fetch_with_odd_surb_is_silent() {
        let mut s = MailboxService::new(&Limits::default());
        let k = keys();
        s.handle(put(&k, b"one", 1), NOW);
        let unsigned = Message::Fetch {
            mailbox_id: k.mailbox_id(),
            read_auth: sign_read(&k, ReadOp::Fetch, b"", NOW, [0; 16]),
            max: 64,
            surbs: vec![vec![0x5C; surb_len() + 16]],
            after: None,
            head: None,
        };
        let (op, bound) = envelope::read_bound(&unsigned).unwrap();
        let Message::Fetch {
            mailbox_id, surbs, ..
        } = unsigned
        else {
            unreachable!()
        };
        let msg = Message::Fetch {
            mailbox_id,
            read_auth: sign_read(&k, op, &bound, NOW, [9; 16]),
            max: 64,
            surbs,
            after: None,
            head: None,
        };
        assert!(s.handle(msg, NOW).is_empty());
    }

    #[test]
    fn large_blobs_come_back_alone_in_large_replies() {
        let mut s = MailboxService::new(&Limits::default());
        let k = keys();
        let big = |b: u8| vec![b; 32_000];
        let blobs = [b"a".to_vec(), big(1), b"b".to_vec(), b"c".to_vec(), big(2)];
        for (i, b) in blobs.iter().enumerate() {
            s.handle(put(&k, b, i as u8 + 1), NOW);
        }
        let r = s.handle(fetch(&k, &k, 6, 10, NOW), NOW);
        let got: Vec<(SizeClass, Vec<Vec<u8>>, bool)> = r
            .iter()
            .map(|x| {
                let (b, more) = blobs_of(x);
                (x.class, b, more)
            })
            .collect();
        assert_eq!(
            got,
            vec![
                (SizeClass::Small, vec![b"a".to_vec()], true),
                (SizeClass::Large, vec![big(1)], true),
                (SizeClass::Small, vec![b"b".to_vec(), b"c".to_vec()], true),
                (SizeClass::Large, vec![big(2)], false),
            ]
        );
        assert!(r
            .iter()
            .all(|x| x.message.len() <= max_message_len(x.class)));
        // Out of SURBs: `more` tells the client to fetch on.
        let r = s.handle(fetch(&k, &k, 1, 11, NOW), NOW);
        assert_eq!((r.len(), r[0].class), (1, SizeClass::Small));
        assert!(blobs_of(&r[0]).1);
    }

    #[test]
    fn head_fetch_returns_only_the_first_bytes_of_each_blob() {
        let mut s = MailboxService::new(&Limits::default());
        let k = keys();
        // 132 attachment-sized blobs, each starting with its index.
        let blob = |i: u16| {
            let mut b = vec![0xEE; 32_020];
            b[..4].copy_from_slice(&[1, 2, (i >> 8) as u8, i as u8]);
            b
        };
        for i in 0..132u16 {
            let mut nonce = [0; 16];
            nonce[..2].copy_from_slice(&i.to_be_bytes());
            let b = blob(i);
            s.handle(
                Message::Put {
                    mailbox_id: k.mailbox_id(),
                    write_auth: sign_put(&k, &b, nonce),
                    blob: b,
                },
                NOW,
            );
        }
        let r = s.handle(fetch_with(&k, &k, 3, 10, NOW, None, Some(4), 1000), NOW);
        let mut heads = Vec::new();
        for (n, x) in r.iter().enumerate() {
            assert!(x.message.len() <= max_message_len(x.class));
            let (blobs, more) = blobs_of(x);
            assert!(blobs.len() <= envelope::MAX_BLOBS);
            assert_eq!(more, n + 1 < r.len());
            heads.extend(blobs);
        }
        assert_eq!(r.len(), 3, "64 + 64 + 4 heads");
        let want: Vec<Vec<u8>> = (0..132u16).map(|i| blob(i)[..4].to_vec()).collect();
        assert_eq!(heads, want);
        // One SURB: the first 64 heads, and `more`.
        let r = s.handle(fetch_with(&k, &k, 1, 11, NOW, None, Some(4), 1000), NOW);
        assert_eq!(r.len(), 1);
        let (blobs, more) = blobs_of(&r[0]);
        assert_eq!((blobs.len(), more), (64, true));
        // With `after`: only the newer heads; the blobs are still all held.
        let ids = ids_of(&r[0]);
        let r = s.handle(
            fetch_with(&k, &k, 2, 12, NOW, Some(ids[63]), Some(4), 1000),
            NOW,
        );
        let rest: Vec<Vec<u8>> = r.iter().flat_map(|x| blobs_of(x).0).collect();
        assert_eq!(rest, want[64..].to_vec());
        let r = s.handle(fetch(&k, &k, 1, 13, NOW), NOW);
        assert_eq!(blobs_of(&r[0]).0[0], blob(0));
    }

    #[test]
    fn signature_covers_head() {
        let mut s = MailboxService::new(&Limits::default());
        let k = keys();
        s.handle(put(&k, b"one", 1), NOW);
        let Message::Fetch {
            mailbox_id,
            read_auth,
            max,
            surbs: sb,
            ..
        } = fetch(&k, &k, 1, 11, NOW)
        else {
            unreachable!()
        };
        let forged = Message::Fetch {
            mailbox_id,
            read_auth,
            max,
            surbs: sb,
            after: None,
            head: Some(4),
        };
        assert!(s.handle(forged, NOW).is_empty());
    }
}
