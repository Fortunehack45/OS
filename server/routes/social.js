import crypto from 'node:crypto';
import { execFile } from 'node:child_process';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { z } from 'zod';
import { decryptMessage, encryptMessage, generateId, getProtectedMediaKey, hashSecret, verifyToken } from '../utils/crypto.js';
import { inspectAudioPayload, inspectImagePayloadStrong, inspectVideoPayloadStrong } from '../utils/mediaGuard.js';
import {
  escapeScriptJson,
  isSafeMediaMime,
  sanitizePublicOrigin,
  timingSafeStringEqual,
  validateOutboundUrl,
  validateSafeBrowserUrl,
} from '../utils/urlSecurity.js';
import {
  rankForYouFeed,
  rankSuggestedCreators,
  getTrendingTopics,
  rankSearchCreators,
} from '../services/algorithm.js';
import { cacheService } from '../services/cacheService.js';
import {
  applyPositiveEngagementSignal,
  enqueueFypTelemetryEvents,
  flushFypTelemetryQueue,
  recordUserFeedFeedback,
} from '../services/fypService.js';
import { registerCommunityGroupRoutes } from './community_group.js';
import { loadMessageReactionDetails, loadMessageReactionsMap, toggleMessageReaction } from '../services/reactions.js';
import { extractExternalLinkPreview, fetchExternalLinkPreview, fetchReaderArticle } from '../services/linkPreview.js';
import { isPeerDmTyping, setDmTyping } from '../services/typing.js';
import { logSecurityEvent } from '../services/securityLogger.js';
import { processAiMentions, extractRequestGeoHints } from '../services/aiAgentService.js';
import {
  computePreviewVersion,
  enqueueVideoPosterJob,
  extractVideoCoverWithPlayOverlay,
  generateBrandedFallbackPng,
  invalidatePostPreviewCache,
  invalidateProfilePreviewCache,
  renderOgPageHtml,
} from '../services/ogPreviewService.js';
import { publishDraftRow } from '../services/scheduledPosts.js';

const PROTECTED_MEDIA_KEY = getProtectedMediaKey('boo-protected-media-v1');

function signProtectedMediaParams(postId, idx, ttlSec = 300) {
  const exp = Math.floor(Date.now() / 1000) + ttlSec;
  const sig = crypto
    .createHmac('sha256', PROTECTED_MEDIA_KEY)
    .update(`${postId}:${idx}:${exp}`)
    .digest('base64url');
  return `exp=${exp}&sig=${sig}`;
}

function verifyProtectedMediaSig(postId, idx, expRaw, sigRaw) {
  const exp = Number(expRaw);
  if (!Number.isFinite(exp) || exp < Math.floor(Date.now() / 1000)) return false;
  const expected = crypto
    .createHmac('sha256', PROTECTED_MEDIA_KEY)
    .update(`${postId}:${idx}:${exp}`)
    .digest('base64url');
  return timingSafeStringEqual(String(sigRaw || ''), expected);
}

function safeDecryptDm(raw) {
  if (!raw || typeof raw !== 'string') return '';
  return decryptMessage(raw);
}

const USERNAME_REGEX = /^[a-z0-9_]{3,15}$/;

function parseMediaItems(raw, fallbackUrl = '') {
  if (raw && typeof raw === 'string') {
    try {
      const parsed = JSON.parse(raw);
      if (Array.isArray(parsed) && parsed.length > 0) return parsed;
    } catch {
      // ignore malformed JSON
    }
  }
  if (fallbackUrl && (fallbackUrl.startsWith('http') || fallbackUrl.startsWith('data:image/'))) {
    return [{ type: 'image', url: fallbackUrl }];
  }
  return [];
}

async function createNotification(db, { userId, actorId, type, title, body, targetId = null }) {
  if (userId === actorId) return;
  await db.run(`
    INSERT INTO notifications (id, user_id, actor_id, type, title, body, target_id, is_read, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)
  `, generateId(), userId, actorId, type, title, body, targetId, new Date().toISOString());
}

async function hydratePosts(db, rawPosts, viewerId, mediaOrigin = '') {
  if (!rawPosts || rawPosts.length === 0) return [];

  const postJoinSelect = `
    SELECT
      p.*,
      u.display_alias as author_alias, u.username as author_username,
      u.avatar_url as author_avatar, u.kyc_status as author_kyc, u.precise_location as author_location,
      u.subscription_price_ngn as author_subscription_price_ngn,
      cu.display_alias as collab_alias, cu.username as collab_username,
      cu.avatar_url as collab_avatar, cu.kyc_status as collab_kyc
    FROM posts p
    JOIN users u ON u.id = p.author_id
    LEFT JOIN users cu ON cu.id = p.collab_user_id
  `;

  const makeIn = (arr) => arr.map(() => '?').join(', ');

  // Step 1: Batch-fetch all original posts & quoted posts referenced by rawPosts
  const firstHopIds = new Set();
  const targetIdsSet = new Set();
  for (const p of rawPosts) {
    const tid = p.post_type === 'REPOST' && p.original_post_id ? p.original_post_id : p.id;
    targetIdsSet.add(tid);
    if (p.post_type === 'REPOST' && p.original_post_id) firstHopIds.add(p.original_post_id);
    if (p.quoted_post_id) firstHopIds.add(p.quoted_post_id);
  }

  const extraPostsMap = new Map();
  if (firstHopIds.size > 0) {
    const ids = [...firstHopIds];
    const rows = await db.all(`${postJoinSelect} WHERE p.id IN (${makeIn(ids)})`, ...ids);
    const secondHopIds = new Set();
    for (const r of rows) {
      extraPostsMap.set(r.id, r);
      if (r.post_type === 'REPOST' && r.original_post_id && !extraPostsMap.has(r.original_post_id)) {
        secondHopIds.add(r.original_post_id);
      }
      if (r.quoted_post_id && !extraPostsMap.has(r.quoted_post_id)) {
        secondHopIds.add(r.quoted_post_id);
      }
    }
    if (secondHopIds.size > 0) {
      const ids2 = [...secondHopIds];
      const rows2 = await db.all(`${postJoinSelect} WHERE p.id IN (${makeIn(ids2)})`, ...ids2);
      for (const r of rows2) extraPostsMap.set(r.id, r);
    }
  }

  const commentRefIds = new Set();
  for (const p of [...rawPosts, ...extraPostsMap.values()]) {
    if (p.original_comment_id) commentRefIds.add(p.original_comment_id);
    if (p.quoted_comment_id) commentRefIds.add(p.quoted_comment_id);
  }
  const extraCommentsMap = new Map();
  if (commentRefIds.size > 0) {
    const cIds = [...commentRefIds];
    const cRows = await db.all(
      `SELECT c.id, c.post_id, c.parent_comment_id, c.author_id, c.content, c.media_items, c.created_at,
              u.display_alias as author_alias, u.username as author_username,
              u.avatar_url as author_avatar, u.kyc_status as author_kyc, u.org_verified as author_org_verified
       FROM post_comments c
       JOIN users u ON u.id = c.author_id
       WHERE c.id IN (${makeIn(cIds)})`,
      ...cIds
    );
    for (const cr of cRows) {
      extraCommentsMap.set(cr.id, {
        ...cr,
        author_org_verified: Boolean(cr.author_org_verified),
        media_items: parseMediaItems(cr.media_items, ''),
      });
    }
  }

  // Collect all unique author IDs (for paywall subscriptions + prices)
  const allRowsForPaywall = [...rawPosts, ...extraPostsMap.values()];
  const subAuthorIds = [...new Set(
    allRowsForPaywall
      .filter((r) => Boolean(r.subscribers_only) && r.author_id !== viewerId)
      .map((r) => r.author_id)
  )];
  const priceAuthorIds = [...new Set(
    allRowsForPaywall
      .filter((r) => typeof r.author_subscription_price_ngn !== 'number')
      .map((r) => r.author_id)
  )];

  const allAuthorIds = [...new Set(allRowsForPaywall.map((r) => r.author_id).filter(Boolean))];
  const targetIds = [...targetIdsSet];
  const tIn = makeIn(targetIds);

  // Step 2: Single parallel Promise.all batch for ALL counts, viewer flags, tags, hashtags, paywall & org badges
  const [
    likesCounts,
    repostsCounts,
    quotesCounts,
    commentsCounts,
    bookmarksCounts,
    viewerLikes,
    viewerReposts,
    viewerBookmarks,
    taggedRows,
    hashtagRows,
    viewerSubs,
    authorPrices,
    authorOrgRows,
    authorAffilRows,
    viewerFollowingRows,
    followsMeRows,
    pollRows,
    pollVoteRows,
    myPollVoteRows,
  ] = await Promise.all([
    db.all(`SELECT post_id, COUNT(*) as c FROM post_likes WHERE post_id IN (${tIn}) GROUP BY post_id`, ...targetIds),
    db.all(`SELECT original_post_id as post_id, COUNT(*) as c FROM posts WHERE post_type = 'REPOST' AND original_post_id IN (${tIn}) GROUP BY original_post_id`, ...targetIds),
    db.all(`SELECT quoted_post_id as post_id, COUNT(*) as c FROM posts WHERE quoted_post_id IN (${tIn}) GROUP BY quoted_post_id`, ...targetIds),
    db.all(`SELECT post_id, COUNT(*) as c FROM post_comments WHERE post_id IN (${tIn}) GROUP BY post_id`, ...targetIds),
    db.all(`SELECT post_id, COUNT(*) as c FROM post_bookmarks WHERE post_id IN (${tIn}) GROUP BY post_id`, ...targetIds),
    db.all(`SELECT post_id FROM post_likes WHERE user_id = ? AND post_id IN (${tIn})`, viewerId, ...targetIds),
    db.all(`SELECT original_post_id as post_id FROM posts WHERE author_id = ? AND post_type = 'REPOST' AND original_post_id IN (${tIn})`, viewerId, ...targetIds),
    db.all(`SELECT post_id FROM post_bookmarks WHERE user_id = ? AND post_id IN (${tIn})`, viewerId, ...targetIds),
    db.all(`
      SELECT pt.post_id, u.id, u.display_alias, u.username
      FROM post_tags pt
      JOIN users u ON u.id = pt.tagged_user_id
      WHERE pt.post_id IN (${tIn})
    `, ...targetIds),
    db.all(`SELECT post_id, tag FROM post_hashtags WHERE post_id IN (${tIn})`, ...targetIds),
    subAuthorIds.length > 0
      ? db.all(`SELECT target_user_id FROM subscriptions WHERE subscriber_id = ? AND target_user_id IN (${makeIn(subAuthorIds)})`, viewerId, ...subAuthorIds)
      : Promise.resolve([]),
    priceAuthorIds.length > 0
      ? db.all(`SELECT id, subscription_price_ngn FROM users WHERE id IN (${makeIn(priceAuthorIds)})`, ...priceAuthorIds)
      : Promise.resolve([]),
    allAuthorIds.length > 0
      ? db.all(`SELECT id, org_verified FROM users WHERE id IN (${makeIn(allAuthorIds)})`, ...allAuthorIds)
      : Promise.resolve([]),
    allAuthorIds.length > 0
      ? db.all(`
          SELECT oa.affiliate_user_id, o.id as org_id, o.display_alias, o.org_name, o.username, o.avatar_url
          FROM organization_affiliations oa
          JOIN users o ON o.id = oa.org_user_id
          JOIN users au ON au.id = oa.affiliate_user_id
          WHERE oa.affiliate_user_id IN (${makeIn(allAuthorIds)}) AND o.org_verified = 1 AND (au.kyc_status = 'VERIFIED' OR au.org_verified = 1)
        `, ...allAuthorIds)
      : Promise.resolve([]),
    allAuthorIds.length > 0
      ? db.all(`SELECT target_user_id FROM follows WHERE follower_id = ? AND target_user_id IN (${makeIn(allAuthorIds)})`, viewerId, ...allAuthorIds)
      : Promise.resolve([]),
    allAuthorIds.length > 0
      ? db.all(`SELECT follower_id FROM follows WHERE target_user_id = ? AND follower_id IN (${makeIn(allAuthorIds)})`, viewerId, ...allAuthorIds)
      : Promise.resolve([]),
    db.all(`SELECT post_id, options_json, ends_at FROM polls WHERE post_id IN (${tIn})`, ...targetIds).catch(() => []),
    db.all(`SELECT post_id, option_id, COUNT(*) as c FROM poll_votes WHERE post_id IN (${tIn}) GROUP BY post_id, option_id`, ...targetIds).catch(() => []),
    db.all(`SELECT post_id, option_id FROM poll_votes WHERE user_id = ? AND post_id IN (${tIn})`, viewerId, ...targetIds).catch(() => []),
  ]);

  const communityIds = Array.from(new Set(rawPosts.map((r) => r.community_id).filter(Boolean)));
  const communityRows = communityIds.length > 0
    ? await db.all(`SELECT id, slug, name, avatar_url FROM communities WHERE id IN (${makeIn(communityIds)})`, ...communityIds).catch(() => [])
    : [];
  const communityMap = new Map(communityRows.map((c) => [c.id, c]));

  const collabIdSet = new Set(allAuthorIds);
  for (const r of [...rawPosts, ...extraPostsMap.values()]) {
    if (r.collab_user_id) collabIdSet.add(r.collab_user_id);
    if (r.collab_user_ids_json) {
      try {
        const arr = JSON.parse(r.collab_user_ids_json);
        if (Array.isArray(arr)) {
          for (const cid of arr) if (cid) collabIdSet.add(cid);
        }
      } catch {}
    }
  }
  const allCollabIds = Array.from(collabIdSet);
  const collabUserRows = allCollabIds.length > 0
    ? await db.all(
        `SELECT id, username, display_alias, avatar_url, avatar_shape, kyc_status, org_verified, is_organization
         FROM users WHERE id IN (${makeIn(allCollabIds)})`,
        ...allCollabIds
      ).catch(() => [])
    : [];
  const collabUserMap = new Map(collabUserRows.map((u) => [u.id, u]));
  const followingSet = new Set(viewerFollowingRows.map((r) => r.target_user_id));
  const affiliatedOrgMap = new Map();
  for (const r of authorAffilRows) {
    if (!affiliatedOrgMap.has(r.affiliate_user_id)) {
      affiliatedOrgMap.set(r.affiliate_user_id, {
        id: r.org_id,
        display_alias: r.org_name || r.display_alias,
        username: r.username,
        avatar_url: r.avatar_url || '',
      });
    }
  }
  const extraCollabOnlyIds = allCollabIds.filter((id) => !allAuthorIds.includes(id));
  if (extraCollabOnlyIds.length > 0) {
    const [extraAffil, extraFollowing] = await Promise.all([
      db.all(
        `SELECT oa.affiliate_user_id, o.id as org_id, o.display_alias, o.org_name, o.username, o.avatar_url
         FROM organization_affiliations oa
         JOIN users o ON o.id = oa.org_user_id
         WHERE oa.affiliate_user_id IN (${makeIn(extraCollabOnlyIds)}) AND o.org_verified = 1`,
        ...extraCollabOnlyIds
      ).catch(() => []),
      db.all(
        `SELECT target_user_id FROM follows WHERE follower_id = ? AND target_user_id IN (${makeIn(extraCollabOnlyIds)})`,
        viewerId,
        ...extraCollabOnlyIds
      ).catch(() => []),
    ]);
    for (const r of extraAffil) {
      if (!affiliatedOrgMap.has(r.affiliate_user_id)) {
        affiliatedOrgMap.set(r.affiliate_user_id, {
          id: r.org_id,
          display_alias: r.org_name || r.display_alias,
          username: r.username,
          avatar_url: r.avatar_url || '',
        });
      }
    }
    for (const r of extraFollowing) followingSet.add(r.target_user_id);
  }

  const toCountMap = (rows) => {
    const m = new Map();
    for (const r of rows) m.set(r.post_id, Number(r.c || 0));
    return m;
  };
  const likesMap = toCountMap(likesCounts);
  const repostsMap = toCountMap(repostsCounts);
  const quotesMap = toCountMap(quotesCounts);
  const commentsMap = toCountMap(commentsCounts);
  const bookmarksMap = toCountMap(bookmarksCounts);

  const likedSet = new Set(viewerLikes.map((r) => r.post_id));
  const repostedSet = new Set(viewerReposts.map((r) => r.post_id));
  const bookmarkedSet = new Set(viewerBookmarks.map((r) => r.post_id));
  const subscribedSet = new Set(viewerSubs.map((r) => r.target_user_id));
  const followsMeSet = new Set(followsMeRows.map((r) => r.follower_id));

  const priceMap = new Map();
  for (const r of authorPrices) priceMap.set(r.id, r.subscription_price_ngn ?? 5000);

  const orgVerifiedSet = new Set(authorOrgRows.filter((r) => Boolean(r.org_verified)).map((r) => r.id));

  const taggedMap = new Map();
  for (const r of taggedRows) {
    const arr = taggedMap.get(r.post_id) || [];
    arr.push({ id: r.id, display_alias: r.display_alias, username: r.username });
    taggedMap.set(r.post_id, arr);
  }

  const hashtagMap = new Map();
  for (const r of hashtagRows) {
    const arr = hashtagMap.get(r.post_id) || [];
    arr.push(r.tag);
    hashtagMap.set(r.post_id, arr);
  }

  const pollMap = new Map();
  for (const pr of pollRows || []) pollMap.set(pr.post_id, pr);
  const pollVotesMap = new Map();
  for (const vr of pollVoteRows || []) {
    const m = pollVotesMap.get(vr.post_id) || new Map();
    m.set(vr.option_id, Number(vr.c || 0));
    pollVotesMap.set(vr.post_id, m);
  }
  const myPollVoteMap = new Map();
  for (const mv of myPollVoteRows || []) myPollVoteMap.set(mv.post_id, mv.option_id);

  const buildPollSync = (postId) => {
    const rawPoll = pollMap.get(postId);
    if (!rawPoll) return null;
    let rawOpts = [];
    try {
      rawOpts = JSON.parse(rawPoll.options_json || '[]');
    } catch {
      rawOpts = [];
    }
    if (!Array.isArray(rawOpts) || rawOpts.length < 2) return null;
    const counts = pollVotesMap.get(postId) || new Map();
    const totalVotes = rawOpts.reduce((sum, opt) => sum + (counts.get(opt.id) || 0), 0);
    const isEnded = new Date(rawPoll.ends_at).getTime() <= Date.now();
    return {
      options: rawOpts.map((opt, idx) => {
        const votes = counts.get(opt.id) || 0;
        const img =
          mediaOrigin && typeof opt.image_url === 'string' && opt.image_url.startsWith('data:') && opt.image_url.length > 2048
            ? `${mediaOrigin}/api/media/poll/${postId}/${idx}`
            : opt.image_url || '';
        return {
          id: opt.id,
          label: opt.label,
          ...(img ? { image_url: img } : {}),
          votes,
          pct: totalVotes > 0 ? Math.round((votes / totalVotes) * 100) : 0,
        };
      }),
      total_votes: totalVotes,
      my_vote: myPollVoteMap.get(postId) || null,
      ends_at: rawPoll.ends_at,
      is_ended: isEnded,
    };
  };

  const applyPaywallSync = (row, mediaList) => {
    const isSubsOnly = Boolean(row.subscribers_only);
    const authorPrice =
      typeof row.author_subscription_price_ngn === 'number'
        ? row.author_subscription_price_ngn
        : priceMap.get(row.author_id) ?? 5000;
    const canView =
      !isSubsOnly ||
      row.author_id === viewerId ||
      row.collab_user_id === viewerId ||
      subscribedSet.has(row.author_id);

    const rewriteAvatar = (url, uid) =>
      mediaOrigin && uid && typeof url === 'string' && url.startsWith('data:') && url.length > 2048
        ? `${mediaOrigin}/api/media/avatar/${uid}`
        : url;

    // Parse multi-collaborator IDs (falling back to single collab_user_id)
    let rawCollabIds = [];
    if (row.collab_user_ids_json) {
      try {
        const parsedIds = JSON.parse(row.collab_user_ids_json);
        if (Array.isArray(parsedIds)) rawCollabIds = parsedIds.filter(Boolean);
      } catch {}
    }
    if (rawCollabIds.length === 0 && row.collab_user_id) {
      rawCollabIds = [row.collab_user_id];
    }

    const resolveShape = (u) => {
      if (!u) return undefined;
      if (u.avatar_shape === 'square') return 'square';
      if (u.avatar_shape === 'circle') return 'circle';
      if (u.org_verified || u.is_organization) return 'square';
      return undefined;
    };

    const collabDetails = row.post_type === 'COLLAB'
      ? rawCollabIds
          .map((cid) => collabUserMap.get(cid))
          .filter(Boolean)
          .map((u) => ({
            id: u.id,
            username: u.username,
            display_alias: u.display_alias,
            avatar_url: rewriteAvatar(u.avatar_url || '', u.id),
            avatar_shape: resolveShape(u),
            kyc_status: u.kyc_status || 'UNVERIFIED',
            org_verified: Boolean(u.org_verified),
            affiliated_org: affiliatedOrgMap.get(u.id) || null,
            is_following: followingSet.has(u.id),
          }))
      : [];

    const orgFields = {
      author_org_verified: orgVerifiedSet.has(row.author_id),
      author_affiliated_org: affiliatedOrgMap.get(row.author_id) || null,
      author_is_following: followingSet.has(row.author_id),
      author_follows_me: followsMeSet.has(row.author_id),
      author_avatar: rewriteAvatar(row.author_avatar, row.author_id),
      author_avatar_shape: resolveShape(collabUserMap.get(row.author_id)),
      ...(row.collab_user_id ? { collab_avatar: rewriteAvatar(row.collab_avatar, row.collab_user_id) } : {}),
      ...(collabDetails.length > 0 ? { collaborators: collabDetails } : {}),
      is_ai_generated: Boolean(row.is_ai_generated),
      paid_partnership: Boolean(row.paid_partnership),
      reply_policy: row.reply_policy || 'everyone',
      media_sensitivity: row.media_sensitivity
        ? String(row.media_sensitivity).split(',').map((s) => s.trim()).filter(Boolean)
        : [],
    };

    if (canView) {
      const optimizedMedia = mediaOrigin
        ? mediaList.map((m, idx) =>
            m && typeof m.url === 'string' && m.url.startsWith('data:') && m.url.length > 2048
              ? {
                  ...m,
                  url: `${mediaOrigin}/api/media/post/${row.id}/${idx}${
                    isSubsOnly ? `?${signProtectedMediaParams(row.id, idx)}` : ''
                  }`,
                }
              : m
          )
        : mediaList;
      const optimizedMediaUrl =
        mediaOrigin && typeof row.media_url === 'string' && row.media_url.startsWith('data:') && row.media_url.length > 2048
          ? `${mediaOrigin}/api/media/post/${row.id}/0${
              isSubsOnly ? `?${signProtectedMediaParams(row.id, 0)}` : ''
            }`
          : row.media_url;
      return {
        ...row,
        ...orgFields,
        media_url: optimizedMediaUrl,
        subscribers_only: isSubsOnly,
        is_locked: false,
        unlock_price_ngn: authorPrice,
        locked_media_summary: null,
        media_items: optimizedMedia,
      };
    }

    const photos = mediaList.filter((m) => m.type === 'image').length;
    const videos = mediaList.filter((m) => m.type === 'video').length;
    return {
      ...row,
      ...orgFields,
      content: '',
      media_url: '',
      media_items: [],
      subscribers_only: true,
      is_locked: true,
      unlock_price_ngn: authorPrice,
      locked_media_summary: { photos, videos },
    };
  };

  const hydrateQuotedSync = (quotedId) => {
    if (!quotedId) return null;
    const rawQuoted = extraPostsMap.get(quotedId);
    if (!rawQuoted) return null;
    const resolved =
      rawQuoted.post_type === 'REPOST' && rawQuoted.original_post_id
        ? extraPostsMap.get(rawQuoted.original_post_id) || rawQuoted
        : rawQuoted;
    if (Number(resolved.is_deleted) === 1) {
      return {
        id: resolved.id,
        is_deleted: true,
        deleted_at: resolved.deleted_at || '',
        content: '',
        media_url: '',
        media_items: [],
        author_id: '',
        author_alias: '',
        author_username: '',
        author_avatar: '',
      };
    }
    return applyPaywallSync(resolved, parseMediaItems(resolved.media_items, resolved.media_url));
  };

  // X-style Thread Previews (max 1 shown in feed: author self-thread OR followed account's reply)
  const threadPreviewMap = new Map();
  const threadMoreCountMap = new Map();
  if (targetIds.length > 0) {
    const phT = targetIds.map(() => '?').join(',');
    const targetAuthorMap = new Map();
    for (const p of rawPosts) {
      const tid = p.post_type === 'REPOST' && p.original_post_id ? p.original_post_id : p.id;
      const orig = p.post_type === 'REPOST' && p.original_post_id ? extraPostsMap.get(p.original_post_id) : p;
      if (orig) targetAuthorMap.set(tid, orig.author_id);
    }

    const allThreadComments = await db.all(
      `SELECT c.id, c.post_id, c.parent_comment_id, c.author_id, c.content, c.created_at,
              u.display_alias as author_alias, u.username as author_username,
              u.avatar_url as author_avatar, u.avatar_shape as author_avatar_shape,
              u.kyc_status as author_kyc, u.org_verified as author_org_verified,
              (SELECT COUNT(*) FROM comment_likes cl WHERE cl.comment_id = c.id) as likes_count
       FROM post_comments c
       JOIN users u ON u.id = c.author_id
       WHERE c.post_id IN (${phT})
       ORDER BY c.created_at ASC`,
      ...targetIds
    );

    const byPost = new Map();
    for (const c of allThreadComments) {
      if (!byPost.has(c.post_id)) byPost.set(c.post_id, []);
      byPost.get(c.post_id).push(c);
    }

    // Fetch org affiliations for any thread-preview authors not already in affiliatedOrgMap
    const extraAffUserIds = new Set();
    for (const [tid, list] of byPost.entries()) {
      const postAuthorId = targetAuthorMap.get(tid);
      const authorReplies = list.filter((c) => c.author_id === postAuthorId);
      const followedReplies = list.filter((c) => !c.parent_comment_id && c.author_id !== postAuthorId && followingSet.has(c.author_id));
      let chosen = null;
      let moreCount = 0;
      if (authorReplies.length > 0) {
        chosen = authorReplies.find((c) => !c.parent_comment_id) || authorReplies[0];
        moreCount = Math.max(0, authorReplies.length - 1);
      } else if (followedReplies.length > 0) {
        chosen = followedReplies[followedReplies.length - 1];
        moreCount = Math.max(0, list.length - 1);
      }
      if (chosen) {
        if (!affiliatedOrgMap.has(chosen.author_id)) extraAffUserIds.add(chosen.author_id);
        threadPreviewMap.set(tid, {
          ...chosen,
          is_self_thread: chosen.author_id === postAuthorId,
          author_org_verified: Boolean(chosen.author_org_verified),
          likes_count: Number(chosen.likes_count || 0),
        });
        threadMoreCountMap.set(tid, moreCount);
      }
    }

    if (extraAffUserIds.size > 0) {
      const eIds = [...extraAffUserIds];
      const ePh = eIds.map(() => '?').join(',');
      const eAffs = await db.all(
        `SELECT oa.affiliate_user_id, oa.role_label, o.id, o.display_alias, o.org_name, o.username, o.avatar_url
         FROM organization_affiliations oa
         JOIN users o ON o.id = oa.org_user_id AND o.org_verified = 1
         WHERE oa.affiliate_user_id IN (${ePh})`,
        ...eIds
      );
      for (const a of eAffs) {
        if (!affiliatedOrgMap.has(a.affiliate_user_id)) {
          affiliatedOrgMap.set(a.affiliate_user_id, {
            id: a.id,
            display_alias: a.org_name || a.display_alias,
            username: a.username,
            avatar_url: a.avatar_url,
            role_label: a.role_label || '',
          });
        }
      }
    }

    for (const [tid, tp] of threadPreviewMap.entries()) {
      const av =
        mediaOrigin && tp.author_id && typeof tp.author_avatar === 'string' && tp.author_avatar.startsWith('data:') && tp.author_avatar.length > 2048
          ? `${mediaOrigin}/api/media/avatar/${tp.author_id}`
          : tp.author_avatar;
      threadPreviewMap.set(tid, {
        ...tp,
        author_avatar: av,
        author_affiliated_org: affiliatedOrgMap.get(tp.author_id) || null,
      });
    }
  }

  return rawPosts.map((p) => {
    const targetId = p.post_type === 'REPOST' && p.original_post_id ? p.original_post_id : p.id;
    const rawOriginal = p.post_type === 'REPOST' && p.original_post_id ? extraPostsMap.get(p.original_post_id) || null : null;
    const tagged = taggedMap.get(targetId) || [];
    const hashtags = hashtagMap.get(targetId) || [];
    const hydratedSelf = applyPaywallSync(p, parseMediaItems(p.media_items, p.media_url));
    const resolvedPoll = hydratedSelf.is_locked ? null : buildPollSync(targetId);

    const originalPost = rawOriginal
      ? {
          ...applyPaywallSync(rawOriginal, parseMediaItems(rawOriginal.media_items, rawOriginal.media_url)),
          quoted_post: hydrateQuotedSync(rawOriginal.quoted_post_id),
          tagged_users: tagged,
          hashtags,
          poll: resolvedPoll,
        }
      : null;

    const quotedPost = originalPost ? originalPost.quoted_post : hydrateQuotedSync(p.quoted_post_id);

    let parsedLinkPreview = null;
    if (p.link_preview_json) {
      try {
        parsedLinkPreview = JSON.parse(p.link_preview_json);
      } catch {
        parsedLinkPreview = null;
      }
    }
    const comm = p.community_id ? communityMap.get(p.community_id) : null;

    return {
      ...hydratedSelf,
      is_deleted: Boolean(p.is_deleted),
      deleted_at: p.deleted_at || '',
      content: Number(p.is_deleted) === 1 ? '' : hydratedSelf.content,
      media_url: Number(p.is_deleted) === 1 ? '' : hydratedSelf.media_url,
      media_items: Number(p.is_deleted) === 1 ? [] : hydratedSelf.media_items,
      poll: Number(p.is_deleted) === 1 ? null : resolvedPoll,
      community: comm
        ? {
            id: comm.id,
            slug: comm.slug,
            name: comm.name,
            avatar_url:
              mediaOrigin && comm.avatar_url && comm.avatar_url.startsWith('data:')
                ? `${mediaOrigin}/api/communities/${comm.id}/avatar`
                : comm.avatar_url || '',
          }
        : null,
      is_community_pinned: Boolean(p.is_community_pinned),
      link_preview: Number(p.is_deleted) === 1 ? null : parsedLinkPreview,
      quoted_post: Number(p.is_deleted) === 1 ? null : (quotedPost || null),
      tagged_users: Number(p.is_deleted) === 1 ? [] : tagged,
      hashtags: Number(p.is_deleted) === 1 ? [] : hashtags,
      thread_preview: hydratedSelf.is_locked || Number(p.is_deleted) === 1 ? null : threadPreviewMap.get(targetId) || null,
      thread_more_count: hydratedSelf.is_locked || Number(p.is_deleted) === 1 ? 0 : threadMoreCountMap.get(targetId) || 0,
      views_count: originalPost ? originalPost.views_count : p.views_count ?? 0,
      likes_count: likesMap.get(targetId) || 0,
      reposts_count: repostsMap.get(targetId) || 0,
      quotes_count: quotesMap.get(targetId) || 0,
      comments_count: commentsMap.get(targetId) || 0,
      bookmarks_count: bookmarksMap.get(targetId) || 0,
      liked_by_me: likedSet.has(targetId),
      reposted_by_me: repostedSet.has(targetId),
      bookmarked_by_me: bookmarkedSet.has(targetId),
      original_post: originalPost || null,
      original_comment: p.original_comment_id ? extraCommentsMap.get(p.original_comment_id) || null : null,
      quoted_comment: p.quoted_comment_id ? extraCommentsMap.get(p.quoted_comment_id) || null : null,
    };
  });
}

const AFFILIATION_ID_CAP = 400;

async function enrichAffiliations(db, body) {
  if (!body || typeof body !== 'object') return;
  const userNodes = new Map(); // userId -> [nodes needing `affiliated_org`]
  const actorNodes = new Map(); // userId -> [notification nodes needing `actor_affiliated_org`]
  const add = (map, id, node) => {
    const list = map.get(id);
    if (list) list.push(node);
    else if (map.size < AFFILIATION_ID_CAP) map.set(id, [node]);
  };

  const walk = (node, depth) => {
    if (!node || typeof node !== 'object' || depth > 6) return;
    if (Array.isArray(node)) {
      for (const item of node) walk(item, depth + 1);
      return;
    }
    if (
      typeof node.id === 'string' &&
      typeof node.username === 'string' &&
      typeof node.display_alias === 'string' &&
      node.affiliated_org === undefined
    ) {
      add(userNodes, node.id, node);
    }
    if (typeof node.actor_id === 'string' && node.actor_username && node.actor_affiliated_org === undefined) {
      add(actorNodes, node.actor_id, node);
    }
    for (const key of Object.keys(node)) {
      if (key === 'affiliated_org' || key.endsWith('_affiliated_org')) continue;
      const v = node[key];
      if (v && typeof v === 'object') walk(v, depth + 1);
    }
  };
  walk(body, 0);

  const ids = [...new Set([...userNodes.keys(), ...actorNodes.keys()])];
  if (ids.length === 0) return;

  const rows = await db.all(`
    SELECT oa.affiliate_user_id, o.id, o.display_alias, o.org_name, o.username, o.avatar_url, oa.role_label
    FROM organization_affiliations oa
    JOIN users o ON o.id = oa.org_user_id AND o.org_verified = 1
    WHERE oa.affiliate_user_id IN (${ids.map(() => '?').join(',')})
    ORDER BY oa.created_at DESC
  `, ...ids);
  const byUser = new Map();
  for (const r of rows) {
    if (byUser.has(r.affiliate_user_id)) continue;
    byUser.set(r.affiliate_user_id, {
      id: r.id,
      display_alias: r.org_name || r.display_alias,
      username: r.username,
      avatar_url: r.avatar_url || '',
      role_label: r.role_label || '',
    });
  }
  for (const [id, nodes] of userNodes) {
    const org = byUser.get(id) || null;
    for (const n of nodes) n.affiliated_org = org;
  }
  for (const [id, nodes] of actorNodes) {
    const org = byUser.get(id) || null;
    for (const n of nodes) n.actor_affiliated_org = org;
  }
}

export function registerSocialRoutes(app, db, requireAuth, options = {}) {
  const passthrough = (_req, _res, next) => next();
  const sensitiveLimiter = options.sensitiveLimiter || passthrough;
  const isProd =
    options.isProd ??
    (process.env.NODE_ENV === 'production' || Boolean(process.env.VERCEL && process.env.VERCEL_ENV !== 'development'));
  // ---------------------------------------------------------------------------
  // Affiliation badges everywhere: every user object leaving the API (search, lists, mentions,
  // shares, notifications…) is enriched with the organization it is affiliated with, so the
  // badge renders consistently across the whole app, not just on profiles and posts.
  // ---------------------------------------------------------------------------
  app.use('/api', (req, res, next) => {
    const originalJson = res.json.bind(res);
    res.json = (body) => {
      if (res.statusCode >= 400 || !body || typeof body !== 'object') {
        return originalJson(body);
      }
      enrichAffiliations(db, body)
        .catch(() => {})
        .finally(() => originalJson(body));
      return res;
    };
    next();
  });

  // ---------------------------------------------------------------------------
  // 1. HOME FEED (For You & Subscribers) + POSTS / REPOSTS / COLLABS
  // ---------------------------------------------------------------------------
  app.get('/api/feed', requireAuth, async (req, res) => {
    const communityId = typeof req.query.communityId === 'string' ? req.query.communityId.trim() : '';
    const isCommunityTab = req.query.tab === 'community' && Boolean(communityId);
    const isFollowingTab = req.query.tab === 'following' || req.query.tab === 'subscribers';
    const tab = isCommunityTab ? 'community' : isFollowingTab ? 'following' : 'for_you';
    const cursor = typeof req.query.cursor === 'string' && req.query.cursor.trim() ? req.query.cursor.trim() : '';
    const limit = Math.min(50, Math.max(5, Number(req.query.limit) || 40));

    const cacheKey = `fyp:${req.user.id}:${tab}:${communityId || 'all'}:${cursor || 'head'}:${limit}`;
    const cached = await cacheService.get(cacheKey);
    if (cached) {
      return res.json(cached);
    }

    const baseSelect = `
      SELECT
        p.*,
        u.display_alias as author_alias, u.username as author_username,
        u.avatar_url as author_avatar, u.kyc_status as author_kyc, u.precise_location as author_location,
        cu.display_alias as collab_alias, cu.username as collab_username,
        cu.avatar_url as collab_avatar, cu.kyc_status as collab_kyc
      FROM posts p
      JOIN users u ON u.id = p.author_id
      LEFT JOIN users cu ON cu.id = p.collab_user_id
    `;

    const cursorClause = cursor ? ' AND p.created_at < ?' : '';
    const cursorArgs = cursor ? [cursor] : [];

    let rows;
    if (isCommunityTab) {
      rows = await db.all(
        `
          ${baseSelect}
          WHERE COALESCE(p.is_deleted, 0) = 0 AND p.community_id = ?${cursorClause}
          ORDER BY p.is_community_pinned DESC, p.created_at DESC
          LIMIT ?
        `,
        communityId,
        ...cursorArgs,
        Math.max(limit, 50)
      );
    } else if (tab === 'following') {
      rows = await db.all(
        `
          ${baseSelect}
          WHERE COALESCE(p.is_deleted, 0) = 0
            AND (
              p.author_id IN (SELECT target_user_id FROM follows WHERE follower_id = ?)
              OR p.collab_user_id IN (SELECT target_user_id FROM follows WHERE follower_id = ?)
              OR p.author_id = ?
            )${cursorClause}
          ORDER BY p.created_at DESC
          LIMIT ?
        `,
        req.user.id,
        req.user.id,
        req.user.id,
        ...cursorArgs,
        limit
      );
    } else {
      const candKey = `feed:candidates:${cursor || 'head'}:${limit}`;
      rows = await cacheService.getOrSet(candKey, 8, () =>
        db.all(
          `
            ${baseSelect}
            WHERE COALESCE(p.is_deleted, 0) = 0${cursorClause}
            ORDER BY p.created_at DESC
            LIMIT ?
          `,
          ...cursorArgs,
          Math.max(limit, 40)
        )
      );
    }

    const orderedRows = tab === 'for_you' ? await rankForYouFeed(db, rows, req.user) : rows;
    const slicedRows = orderedRows.slice(0, limit);
    const hydrated = await hydratePosts(db, slicedRows, req.user.id, getMediaOrigin(req));
    const oldestCreated = rows.length > 0 ? rows[rows.length - 1].created_at : null;
    const payload = {
      tab,
      communityId: isCommunityTab ? communityId : null,
      nextCursor: rows.length >= limit ? oldestCreated : null,
      posts: hydrated,
    };
    await cacheService.set(cacheKey, payload, 12);
    res.json(payload);
  });

  app.get('/api/reels', requireAuth, async (req, res) => {
    const isFollowingTab = req.query.tab === 'following' || req.query.tab === 'subscribers';
    const tab = isFollowingTab ? 'following' : 'for_you';
    const limit = Math.min(40, Math.max(5, Number(req.query.limit) || 40));
    const cacheKey = `fyp:${req.user.id}:reels:${tab}:${limit}`;
    const cached = await cacheService.get(cacheKey);
    if (cached) {
      return res.json(cached);
    }

    const baseSelect = `
      SELECT
        p.*,
        u.display_alias as author_alias, u.username as author_username,
        u.avatar_url as author_avatar, u.kyc_status as author_kyc, u.precise_location as author_location,
        cu.display_alias as collab_alias, cu.username as collab_username,
        cu.avatar_url as collab_avatar, cu.kyc_status as collab_kyc
      FROM posts p
      JOIN users u ON u.id = p.author_id
      LEFT JOIN users cu ON cu.id = p.collab_user_id
    `;
    const videoFilter = `COALESCE(p.is_deleted, 0) = 0 AND (p.media_items LIKE '%"type":"video"%' OR p.media_url LIKE '%.mp4%' OR p.media_url LIKE '%.webm%' OR p.media_url LIKE '%.mov%')`;

    const rows =
      tab === 'following'
        ? await db.all(`
            ${baseSelect}
            WHERE ${videoFilter}
              AND (
                p.author_id IN (SELECT target_user_id FROM follows WHERE follower_id = ?)
                OR p.collab_user_id IN (SELECT target_user_id FROM follows WHERE follower_id = ?)
                OR p.author_id = ?
              )
            ORDER BY p.created_at DESC
            LIMIT ?
          `, req.user.id, req.user.id, req.user.id, limit)
        : await db.all(`
            ${baseSelect}
            WHERE ${videoFilter}
            ORDER BY p.created_at DESC
            LIMIT ?
          `, limit);

    const orderedRows = tab === 'for_you' ? await rankForYouFeed(db, rows, req.user) : rows;
    const payload = { tab, posts: await hydratePosts(db, orderedRows, req.user.id, getMediaOrigin(req)) };
    await cacheService.set(cacheKey, payload, 12);
    res.json(payload);
  });

  app.get('/api/discover/suggestions', requireAuth, async (req, res) => {
    const limit = Math.min(25, Math.max(1, Number(req.query.limit) || 10));
    const creators = await rankSuggestedCreators(db, req.user, limit);
    res.json({ creators });
  });

  // Batched FYP telemetry ingestion (non-blocking micro-batch queue + optional immediate flush in tests)
  app.post('/api/fyp/events', requireAuth, async (req, res) => {
    const events = Array.isArray(req.body?.events) ? req.body.events : [];
    const queued = enqueueFypTelemetryEvents(db, req.user.id, events);
    if (req.body?.flushNow) {
      try {
        await flushFypTelemetryQueue(db);
      } catch (err) {
        console.error('[FYP Telemetry] flush failed:', err);
      }
    }
    res.status(202).json({ queued });
  });

  // Explicit user FYP feed feedback controls
  const feedbackSchema = z.object({
    postId: z.string().min(1),
    feedbackType: z.enum(['more_like_this', 'less_like_this', 'not_interested', 'hide']),
  });
  app.post('/api/fyp/feedback', requireAuth, async (req, res) => {
    const parsed = feedbackSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid feedback request' });
    }
    const result = await recordUserFeedFeedback(db, req.user.id, parsed.data);
    res.json(result);
  });

  // Mute / unmute creator from FYP recommendations
  app.post('/api/fyp/mute/:creatorId', requireAuth, async (req, res) => {
    const creatorId = req.params.creatorId;
    if (!creatorId || creatorId === req.user.id) {
      return res.status(400).json({ error: 'Invalid creator id' });
    }
    const existing = await db.get(
      'SELECT 1 FROM user_muted_creators WHERE user_id = ? AND muted_user_id = ?',
      req.user.id,
      creatorId
    );
    if (existing) {
      await db.run('DELETE FROM user_muted_creators WHERE user_id = ? AND muted_user_id = ?', req.user.id, creatorId);
      cacheService.delPrefix(`fyp:${req.user.id}:`);
      return res.json({ muted: false, creatorId });
    }
    await db.run(
      'INSERT INTO user_muted_creators (user_id, muted_user_id, created_at) VALUES (?, ?, ?) ON CONFLICT DO NOTHING',
      req.user.id,
      creatorId,
      new Date().toISOString()
    );
    cacheService.delPrefix(`fyp:${req.user.id}:`);
    res.json({ muted: true, creatorId });
  });

  app.get('/api/discover/trending', requireAuth, async (req, res) => {
    const limit = Math.min(25, Math.max(1, Number(req.query.limit) || 10));
    const topics = await getTrendingTopics(db, limit);
    res.json({ topics });
  });

  app.get('/api/discover/search', requireAuth, async (req, res) => {
    const q = String(req.query.q || '');
    const limit = Math.min(25, Math.max(1, Number(req.query.limit) || 15));
    const creators = await rankSearchCreators(db, q, req.user, limit);
    res.json({ query: q, creators });
  });

  const mediaItemSchema = z.object({
    type: z.enum(['image', 'video']),
    url: z.string().min(10).max(19_000_000),
    isGif: z.boolean().optional(),
    poster: z.string().max(700_000).optional(),
    audit: z.object({
      isAiGenerated: z.boolean().optional(),
      reason: z.string().max(240).optional(),
      aiScore: z.number().optional(),
      hasCameraExif: z.boolean().optional(),
    }).optional(),
  });

  const pollOptionInputSchema = z.object({
    label: z.string().trim().max(60).optional().default(''),
    imageUrl: z.string().max(2_500_000).optional().default(''),
  }).refine(
    (o) => o.label.length > 0 || Boolean(o.imageUrl && o.imageUrl.trim()),
    'Each poll choice needs text or an image.'
  );

  const createPostSchema = z.object({
    content: z.string().max(500).optional().default(''),
    mediaUrl: z.string().max(400).optional().default(''),
    mediaItems: z.array(mediaItemSchema).max(6, 'You can attach up to 6 media items per post.').optional().default([]),
    mediaLayout: z.enum(['grid', 'carousel']).optional().default('grid'),
    collabUserId: z.string().nullable().optional(),
    collabUserIds: z.array(z.string()).max(5, 'You can invite up to 5 collaborators (6 people total including you).').optional().default([]),
    quotedPostId: z.string().nullable().optional(),
    quotedCommentId: z.string().nullable().optional(),
    taggedUserIds: z.array(z.string()).max(10).optional().default([]),
    hideLocation: z.boolean().optional(),
    subscribersOnly: z.boolean().optional().default(false),
    communityId: z.string().nullable().optional(),
    isAiGenerated: z.boolean().optional().default(false),
    paidPartnership: z.boolean().optional().default(false),
    replyPolicy: z.enum(['everyone', 'verified', 'following', 'mentioned', 'following_of_following']).optional().default('everyone'),
    mediaSensitivity: z.array(z.enum(['adult', 'violence', 'other'])).max(3).optional().default([]),
    poll: z.object({
      options: z.array(pollOptionInputSchema).min(2, 'Polls need at least 2 options.').max(4, 'Polls support up to 4 options.'),
      durationHours: z.number().int().min(1).max(168).optional().default(24),
    }).nullable().optional(),
  });

  app.post('/api/posts', requireAuth, async (req, res) => {
    const parsed = createPostSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid post' });
    }
    const {
      content,
      mediaUrl,
      mediaItems,
      mediaLayout,
      collabUserId,
      collabUserIds,
      quotedPostId,
      quotedCommentId,
      taggedUserIds,
      hideLocation,
      subscribersOnly,
      communityId,
      isAiGenerated,
      paidPartnership,
      replyPolicy,
      mediaSensitivity,
      poll,
    } = parsed.data;
    const trimmedContent = content.trim();
    if (!trimmedContent && mediaItems.length === 0 && !mediaUrl.trim() && !quotedPostId && !quotedCommentId && !poll) {
      return res.status(400).json({ error: 'Add text, a poll, photo(s), GIF, or video(s) to post.' });
    }

    let resolvedCommunityId = null;
    if (communityId) {
      const comm = await db.get('SELECT id, is_disabled, only_mods_post FROM communities WHERE id = ?', communityId);
      if (!comm) return res.status(404).json({ error: 'Community not found.' });
      const mem = await db.get(
        "SELECT role, status FROM community_members WHERE community_id = ? AND user_id = ? AND status = 'active'",
        communityId,
        req.user.id
      );
      if (!mem) {
        return res.status(403).json({ error: 'Join this community before posting in it.' });
      }
      if (Boolean(comm.is_disabled) && mem.role !== 'admin') {
        return res.status(403).json({ error: 'This community is currently disabled.' });
      }
      if (Boolean(comm.only_mods_post) && mem.role !== 'admin' && mem.role !== 'moderator') {
        return res.status(403).json({ error: 'Only community admins and moderators can post right now.' });
      }
      resolvedCommunityId = communityId;
    }

    let resolvedQuotedId = null;
    let quotedTarget = null;
    if (quotedPostId) {
      const qPost = await db.get('SELECT id, author_id, post_type, original_post_id FROM posts WHERE id = ?', quotedPostId);
      if (!qPost) return res.status(404).json({ error: 'Quoted post not found.' });
      resolvedQuotedId = qPost.post_type === 'REPOST' && qPost.original_post_id ? qPost.original_post_id : qPost.id;
      quotedTarget = await db.get('SELECT id, author_id FROM posts WHERE id = ?', resolvedQuotedId);
    }

    let resolvedQuotedCommentId = null;
    let quotedCommentTarget = null;
    if (quotedCommentId) {
      const qComment = await db.get('SELECT id, author_id, post_id FROM post_comments WHERE id = ?', quotedCommentId);
      if (!qComment) return res.status(404).json({ error: 'Quoted comment not found.' });
      resolvedQuotedCommentId = qComment.id;
      quotedCommentTarget = qComment;
    }

    // Validate & scan every attached image/video (AI content is allowed & auto-labeled "Made with AI")
    let autoDetectedAi = false;
    const cleanMedia = [];
    for (const item of mediaItems) {
      if (item.type === 'image') {
        const verdict = await inspectImagePayloadStrong(item.url, {
          context: 'post',
          requireFace: false,
          clientAudit: item.audit || null,
        });
        if (!verdict.ok) {
          return res.status(422).json({ error: verdict.error, code: verdict.code });
        }
        if (verdict.isAi) autoDetectedAi = true;
        cleanMedia.push({
          type: 'image',
          url: item.url,
          ...(item.isGif ? { isGif: true } : {}),
        });
      } else {
        const verdict = await inspectVideoPayloadStrong(item.url, { clientAudit: item.audit || null });
        if (!verdict.ok) {
          return res.status(422).json({ error: verdict.error, code: verdict.code });
        }
        if (verdict.isAi) autoDetectedAi = true;
        const posterMatch =
          typeof item.poster === 'string' ? /^data:(image\/[a-z0-9+.-]+);base64,/i.exec(item.poster) : null;
        const safePoster = posterMatch && isSafeMediaMime(posterMatch[1]) ? item.poster.slice(0, 600_000) : null;
        cleanMedia.push({
          type: 'video',
          url: item.url,
          ...(item.isGif ? { isGif: true } : {}),
          ...(safePoster ? { poster: safePoster } : {}),
        });
      }
    }

    let cleanPollOptions = null;
    if (poll && Array.isArray(poll.options) && poll.options.length >= 2) {
      cleanPollOptions = [];
      for (let i = 0; i < poll.options.length; i += 1) {
        const opt = poll.options[i];
        let img = String(opt.imageUrl || '').trim();
        if (img) {
          const verdict = await inspectImagePayloadStrong(img, { context: 'post', requireFace: false });
          if (!verdict.ok) {
            return res.status(422).json({ error: verdict.error, code: verdict.code });
          }
          if (verdict.isAi) autoDetectedAi = true;
        }
        cleanPollOptions.push({
          id: `opt_${i + 1}`,
          label: opt.label.trim(),
          ...(img ? { image_url: img } : {}),
        });
      }
    }

    if (mediaUrl.trim()) {
      const verdict = await inspectImagePayloadStrong(mediaUrl.trim(), { context: 'post', requireFace: false });
      if (!verdict.ok) {
        return res.status(422).json({ error: verdict.error, code: verdict.code });
      }
      if (verdict.isAi) autoDetectedAi = true;
      if (cleanMedia.length === 0) {
        cleanMedia.push({ type: 'image', url: mediaUrl.trim() });
      }
    }

    const cleanCollabIds = Array.isArray(collabUserIds)
      ? [...new Set(collabUserIds.map((x) => String(x || '').trim()).filter((x) => x && x !== req.user.id))]
      : [];
    if (cleanCollabIds.length > 5) {
      return res.status(400).json({ error: 'You can invite up to 5 collaborators (6 people total including you).' });
    }
    if (cleanCollabIds.length > 0) {
      for (const cid of cleanCollabIds) {
        const partner = await db.get('SELECT id FROM users WHERE id = ?', cid);
        if (!partner) return res.status(404).json({ error: 'One or more selected collaborators were not found.' });
      }
      const draftId = generateId();
      const nowIso = new Date().toISOString();
      const shouldShowLoc =
        hideLocation !== undefined ? !hideLocation : Boolean(req.user.show_location_on_posts);
      const resolvedLoc = shouldShowLoc ? (req.user.precise_location || req.user.city).trim() : '';

      await db.run(
        `INSERT INTO post_drafts (
          id, user_id, status, content, thread_items_json, media_items_json,
          media_layout, poll_json, location_tag, subscribers_only, community_id,
          reply_to_post_id, reply_to_username, quoted_post_id, collab_user_ids_json, collab_hold_notified,
          scheduled_for, repeat_rule, reminder_5m_sent, reminder_upcoming_sent, created_at, updated_at
        ) VALUES (?, ?, 'PENDING_COLLAB', ?, '[]', ?, ?, ?, ?, ?, ?, NULL, NULL, ?, ?, 0, NULL, 'once', 0, 0, ?, ?)`,
        draftId,
        req.user.id,
        trimmedContent,
        JSON.stringify(cleanMedia),
        mediaLayout || 'grid',
        poll ? JSON.stringify(poll) : null,
        resolvedLoc,
        subscribersOnly ? 1 : 0,
        communityId || null,
        quotedPostId || null,
        JSON.stringify(cleanCollabIds),
        nowIso,
        nowIso
      );

      const snippetText = trimmedContent.replace(/\s+/g, ' ').trim().slice(0, 80);
      for (const cid of cleanCollabIds) {
        await db.run(
          `INSERT INTO collab_invites (id, draft_id, author_id, collaborator_id, status, created_at)
           VALUES (?, ?, ?, ?, 'PENDING', ?)`,
          generateId(),
          draftId,
          req.user.id,
          cid,
          nowIso
        );
        await createNotification(db, {
          userId: cid,
          actorId: req.user.id,
          type: 'COLLAB',
          title: 'Collaboration Invite',
          body: `${req.user.display_alias} (@${req.user.username}) invited you to collaborate on a post${snippetText ? `: "${snippetText}"` : '.'}`,
          targetId: draftId,
        });
      }

      return res.status(201).json({
        pendingCollab: true,
        draftId,
        invitedCount: cleanCollabIds.length,
        message: 'Collaboration invites sent. Your post will publish once everyone accepts.',
      });
    }

    const isCollab = Boolean(collabUserId && collabUserId !== req.user.id);
    if (isCollab) {
      const partner = await db.get('SELECT id FROM users WHERE id = ?', collabUserId);
      if (!partner) return res.status(404).json({ error: 'Selected collaborator not found.' });
    }

    const shouldShowLocation =
      hideLocation !== undefined ? !hideLocation : Boolean(req.user.show_location_on_posts);
    const resolvedLocation = shouldShowLocation ? (req.user.precise_location || req.user.city).trim() : '';

    const firstImage = cleanMedia.find((m) => m.type === 'image')?.url || '';
    const primaryMediaUrl = firstImage.startsWith('http') ? firstImage : mediaUrl.trim();

    const id = generateId();
    const now = new Date().toISOString();

    // Detect internal /g/:inviteCode or /c/:slugOrId links for rich link preview cards
    let linkPreviewJson = null;
    const origin = getPublicOrigin(req);
    const groupLinkMatch = trimmedContent.match(/(?:https?:\/\/[^\s]+)?\/g\/([a-zA-Z0-9_-]{4,32})/);
    const commLinkMatch = !groupLinkMatch && trimmedContent.match(/(?:https?:\/\/[^\s]+)?\/c\/([a-zA-Z0-9_-]{2,64})/);
    if (groupLinkMatch) {
      const grp = await db.get(
        `SELECT g.id, g.name, g.description, g.avatar_url, g.invite_code, g.invite_enabled,
                (SELECT COUNT(*) FROM group_chat_members m WHERE m.group_id = g.id) as member_count
         FROM group_chats g WHERE g.invite_code = ?`,
        groupLinkMatch[1]
      );
      if (grp && grp.invite_enabled) {
        linkPreviewJson = JSON.stringify({
          kind: 'group',
          id: grp.id,
          code: grp.invite_code,
          title: grp.name,
          description: grp.description || 'Boo Group Chat',
          avatarUrl: grp.avatar_url && grp.avatar_url.startsWith('http') ? grp.avatar_url : `${origin}/api/groups/${grp.id}/avatar`,
          memberCount: Number(grp.member_count || 1),
        });
      }
    } else if (commLinkMatch) {
      const comm = await db.get(
        `SELECT c.id, c.slug, c.name, c.description, c.avatar_url,
                (SELECT COUNT(*) FROM community_members m WHERE m.community_id = c.id AND m.status = 'active') as member_count
         FROM communities c WHERE c.slug = ? OR c.id = ?`,
        commLinkMatch[1],
        commLinkMatch[1]
      );
      if (comm) {
        linkPreviewJson = JSON.stringify({
          kind: 'community',
          id: comm.id,
          code: comm.slug || comm.id,
          title: comm.name,
          description: comm.description || 'Boo Community',
          avatarUrl: comm.avatar_url && comm.avatar_url.startsWith('http') ? comm.avatar_url : `${origin}/api/communities/${comm.id}/avatar`,
          memberCount: Number(comm.member_count || 1),
        });
      }
    } else if (req.body?.marketChart && typeof req.body.marketChart === 'object' && req.body.marketChart.symbol) {
      const mcSym = String(req.body.marketChart.symbol).replace(/^\$/, '').toUpperCase().slice(0, 12);
      const mcMode = req.body.marketChart.mode === 'suppressed' ? 'suppressed' : 'chart';
      if (mcSym) {
        linkPreviewJson = JSON.stringify({ kind: 'market_chart', symbol: mcSym, mode: mcMode });
      }
    } else if (req.body?.suppressLinkPreview) {
      linkPreviewJson = JSON.stringify({ kind: 'suppressed' });
    } else if (trimmedContent) {
      const extPreview = await extractExternalLinkPreview(trimmedContent);
      if (extPreview) {
        linkPreviewJson = JSON.stringify(extPreview);
      }
    }

    const finalAiFlag = isAiGenerated || autoDetectedAi ? 1 : 0;
    const finalPaidFlag = paidPartnership ? 1 : 0;
    const finalReplyPolicy = replyPolicy || 'everyone';
    const finalSensitivity = Array.from(new Set(mediaSensitivity || [])).join(',');

    await db.run(`
      INSERT INTO posts (id, author_id, content, media_url, media_items, media_layout, post_type, original_post_id, quoted_post_id, quoted_comment_id, collab_user_id, location_tag, subscribers_only, is_ai_generated, paid_partnership, reply_policy, media_sensitivity, community_id, link_preview_json, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `,
      id,
      req.user.id,
      trimmedContent,
      primaryMediaUrl,
      JSON.stringify(cleanMedia),
      mediaLayout || 'grid',
      isCollab ? 'COLLAB' : 'POST',
      resolvedQuotedId,
      resolvedQuotedCommentId,
      isCollab ? collabUserId : null,
      resolvedLocation,
      subscribersOnly ? 1 : 0,
      finalAiFlag,
      finalPaidFlag,
      finalReplyPolicy,
      finalSensitivity,
      resolvedCommunityId,
      linkPreviewJson,
      now
    );

    if (cleanMedia[0]?.type === 'video') {
      const v = computePreviewVersion(
        id,
        'video',
        cleanMedia[0].poster ? cleanMedia[0].poster.slice(0, 96) : '',
        cleanMedia[0].url ? `${cleanMedia[0].url.length}:${cleanMedia[0].url.slice(0, 96)}` : '',
        now
      );
      enqueueVideoPosterJob({
        postId: id,
        version: v,
        videoUrl: cleanMedia[0].url,
        posterUrl: cleanMedia[0].poster,
        isProd,
      });
    }

    if (quotedCommentTarget && quotedCommentTarget.author_id !== req.user.id) {
      await createNotification(db, {
        userId: quotedCommentTarget.author_id,
        actorId: req.user.id,
        type: 'REPOST',
        title: 'Reply Quoted',
        body: `${req.user.display_alias} (@${req.user.username}) quoted your reply.`,
        targetId: id,
      });
    }

    if (cleanPollOptions && cleanPollOptions.length >= 2) {
      const durationHours = Number(poll?.durationHours || 24);
      const endsAt = new Date(Date.now() + durationHours * 3600 * 1000).toISOString();
      await db.run(
        'INSERT INTO polls (post_id, options_json, ends_at, created_at) VALUES (?, ?, ?, ?)',
        id,
        JSON.stringify(cleanPollOptions),
        endsAt,
        now
      );
    }

    if (quotedTarget && quotedTarget.author_id !== req.user.id) {
      await createNotification(db, {
        userId: quotedTarget.author_id,
        actorId: req.user.id,
        type: 'REPOST',
        title: 'Post Quoted',
        body: `${req.user.display_alias} (@${req.user.username}) quoted your post.`,
        targetId: id,
      });
    }

    // Resolve explicit tagged users + @username mentions in post body (respects allow_tags privacy)
    const taggedSet = new Set();
    for (const uid of taggedUserIds) {
      if (uid && uid !== req.user.id) {
        const u = await db.get('SELECT id, allow_tags FROM users WHERE id = ?', uid);
        if (u && u.allow_tags !== 0) taggedSet.add(u.id);
      }
    }
    const mentionMatches = trimmedContent.matchAll(/(?:^|[\s(])@([a-z0-9_]{3,24})/gi);
    for (const m of mentionMatches) {
      const uname = m[1].toLowerCase();
      const u = await db.get('SELECT id, allow_tags FROM users WHERE lower(username) = ?', uname);
      if (u && u.id !== req.user.id && u.allow_tags !== 0) taggedSet.add(u.id);
    }

    const insertTag = { get: (...a) => db.get('INSERT INTO post_tags (post_id, tagged_user_id, created_at) VALUES (?, ?, ?) ON CONFLICT DO NOTHING', ...a), all: (...a) => db.all('INSERT INTO post_tags (post_id, tagged_user_id, created_at) VALUES (?, ?, ?) ON CONFLICT DO NOTHING', ...a), run: (...a) => db.run('INSERT INTO post_tags (post_id, tagged_user_id, created_at) VALUES (?, ?, ?) ON CONFLICT DO NOTHING', ...a) };
    for (const taggedId of taggedSet) {
      await insertTag.run(id, taggedId, now);
      if (!isCollab || taggedId !== collabUserId) {
        await createNotification(db, {
          userId: taggedId,
          actorId: req.user.id,
          type: 'TAG',
          title: 'Tagged in a Post',
          body: `${req.user.display_alias} (@${req.user.username}) tagged you in a post.`,
          targetId: id,
        });
      }
    }

    // Extract & store #hashtags
    const hashtagSet = new Set();
    const hashMatches = trimmedContent.matchAll(/(?:^|[\s(])#([a-zA-Z0-9_]{2,32})/g);
    for (const m of hashMatches) {
      hashtagSet.add(m[1].toLowerCase());
    }
    const insertHashtag = { get: (...a) => db.get('INSERT INTO post_hashtags (post_id, tag, created_at) VALUES (?, ?, ?) ON CONFLICT DO NOTHING', ...a), all: (...a) => db.all('INSERT INTO post_hashtags (post_id, tag, created_at) VALUES (?, ?, ?) ON CONFLICT DO NOTHING', ...a), run: (...a) => db.run('INSERT INTO post_hashtags (post_id, tag, created_at) VALUES (?, ?, ?) ON CONFLICT DO NOTHING', ...a) };
    for (const tag of hashtagSet) {
      await insertHashtag.run(id, tag, now);
    }

    if (isCollab) {
      await createNotification(db, {
        userId: collabUserId,
        actorId: req.user.id,
        type: 'COLLAB',
        title: 'New Collab Post',
        body: `${req.user.display_alias} (@${req.user.username}) tagged you in a collab post.`,
        targetId: id,
      });
    }

    if (trimmedContent.includes('@') || resolvedQuotedId || resolvedQuotedCommentId) {
      const bgTask = processAiMentions(db, {
        postId: id,
        commentId: null,
        content: trimmedContent,
        requester: req.user,
        quotedPostId: resolvedQuotedId,
        quotedCommentId: resolvedQuotedCommentId,
        geoHints: extractRequestGeoHints(req),
      }).catch(() => {});
      const vCtx = globalThis[Symbol.for('@vercel/request-context')]?.get?.();
      if (vCtx && typeof vCtx.waitUntil === 'function') {
        vCtx.waitUntil(bgTask);
      }
    }

    // Dispatch post notifications to users who turned on the bell for this author
    const postNotifSubs = await db.all(
      "SELECT subscriber_id FROM post_notification_prefs WHERE target_user_id = ? AND mode IN ('all_posts', 'posts_and_replies')",
      req.user.id
    );
    const previewText = trimmedContent
      ? trimmedContent.replace(/\s+/g, ' ').slice(0, 120)
      : cleanMedia.length > 0
        ? 'Shared new media on Boo.'
        : 'Shared a new post on Boo.';
    const notifiedPostUsers = new Set([req.user.id]);
    const postBellTasks = [];
    for (const sub of postNotifSubs) {
      if (notifiedPostUsers.has(sub.subscriber_id)) continue;
      if (taggedSet.has(sub.subscriber_id) || (isCollab && sub.subscriber_id === collabUserId)) continue;
      notifiedPostUsers.add(sub.subscriber_id);
      postBellTasks.push(
        createNotification(db, {
          userId: sub.subscriber_id,
          actorId: req.user.id,
          type: 'POST',
          title: `New post from ${req.user.display_alias}`,
          body: previewText,
          targetId: id,
        }).catch(() => {})
      );
    }
    if (communityId) {
      const [commRow, commMembers] = await Promise.all([
        db.get('SELECT id, name FROM communities WHERE id = ?', communityId),
        db.all('SELECT user_id FROM community_members WHERE community_id = ? AND user_id != ?', communityId, req.user.id),
      ]);
      if (commRow && commMembers.length > 0) {
        for (const cm of commMembers) {
          if (notifiedPostUsers.has(cm.user_id)) continue;
          if (taggedSet.has(cm.user_id) || (isCollab && cm.user_id === collabUserId)) continue;
          notifiedPostUsers.add(cm.user_id);
          postBellTasks.push(
            createNotification(db, {
              userId: cm.user_id,
              actorId: req.user.id,
              type: 'POST',
              title: commRow.name,
              body: `${req.user.display_alias}: ${previewText}`,
              targetId: id,
            }).catch(() => {})
          );
        }
      }
    }
    if (postBellTasks.length > 0) {
      await Promise.all(postBellTasks);
    }

    cacheService.delPrefix('feed:candidates:');
    cacheService.delPrefix('fyp:');

    res.status(201).json({
      id,
      post_type: isCollab ? 'COLLAB' : 'POST',
      media_count: cleanMedia.length,
      tagged_count: taggedSet.size,
      hashtags: Array.from(hashtagSet),
      created_at: now,
    });
  });

  app.post('/api/posts/:id/vote', requireAuth, async (req, res) => {
    const post = await db.get('SELECT id, post_type, original_post_id FROM posts WHERE id = ?', req.params.id);
    if (!post) return res.status(404).json({ error: 'Post not found.' });
    const targetId = post.post_type === 'REPOST' && post.original_post_id ? post.original_post_id : post.id;

    const pollRow = await db.get('SELECT post_id, options_json, ends_at FROM polls WHERE post_id = ?', targetId);
    if (!pollRow) return res.status(404).json({ error: 'Poll not found.' });
    if (new Date(pollRow.ends_at).getTime() <= Date.now()) {
      return res.status(400).json({ error: 'This poll has ended.' });
    }

    const optionId = String(req.body?.optionId || '').trim();
    let options = [];
    try {
      options = JSON.parse(pollRow.options_json || '[]');
    } catch {
      options = [];
    }
    if (!options.some((o) => o.id === optionId)) {
      return res.status(400).json({ error: 'Invalid poll option.' });
    }

    const existing = await db.get(
      'SELECT option_id FROM poll_votes WHERE post_id = ? AND user_id = ?',
      targetId,
      req.user.id
    );
    if (existing) {
      return res.status(409).json({ error: 'You have already voted in this poll.' });
    }

    const now = new Date().toISOString();
    await db.run(
      'INSERT INTO poll_votes (post_id, user_id, option_id, created_at) VALUES (?, ?, ?, ?)',
      targetId,
      req.user.id,
      optionId,
      now
    );

    const voteCounts = await db.all(
      'SELECT option_id, COUNT(*) as c FROM poll_votes WHERE post_id = ? GROUP BY option_id',
      targetId
    );
    const countMap = new Map();
    for (const vc of voteCounts) countMap.set(vc.option_id, Number(vc.c || 0));
    const totalVotes = options.reduce((sum, opt) => sum + (countMap.get(opt.id) || 0), 0);
    const origin = getPublicOrigin(req);

    res.json({
      poll: {
        options: options.map((opt, idx) => {
          const votes = countMap.get(opt.id) || 0;
          const img =
            typeof opt.image_url === 'string' && opt.image_url.startsWith('data:') && opt.image_url.length > 2048
              ? `${origin}/api/media/poll/${targetId}/${idx}`
              : opt.image_url || '';
          return {
            id: opt.id,
            label: opt.label,
            ...(img ? { image_url: img } : {}),
            votes,
            pct: totalVotes > 0 ? Math.round((votes / totalVotes) * 100) : 0,
          };
        }),
        total_votes: totalVotes,
        my_vote: optionId,
        ends_at: pollRow.ends_at,
        is_ended: false,
      },
    });
  });

  // Private Saved Posts / Bookmarks (only visible to the user who saved them)
  app.post('/api/posts/:id/bookmark', requireAuth, async (req, res) => {
    const post = await db.get('SELECT id, post_type, original_post_id FROM posts WHERE id = ?', req.params.id);
    if (!post) return res.status(404).json({ error: 'Post not found.' });
    const targetId = post.post_type === 'REPOST' && post.original_post_id ? post.original_post_id : post.id;

    const existing = await db.get('SELECT 1 FROM post_bookmarks WHERE user_id = ? AND post_id = ?', req.user.id, targetId);
    if (existing) {
      await db.run('DELETE FROM post_bookmarks WHERE user_id = ? AND post_id = ?', req.user.id, targetId);
      return res.json({ bookmarked: false });
    }
    await db.run('INSERT INTO post_bookmarks (user_id, post_id, created_at) VALUES (?, ?, ?)', 
      req.user.id,
      targetId,
      new Date().toISOString()
    );
    void applyPositiveEngagementSignal(db, req.user.id, targetId, 2.0);
    res.json({ bookmarked: true });
  });

  app.get('/api/bookmarks', requireAuth, async (req, res) => {
    const rows = await db.all(`
      SELECT
        p.*,
        u.display_alias as author_alias, u.username as author_username,
        u.avatar_url as author_avatar, u.kyc_status as author_kyc, u.precise_location as author_location,
        cu.display_alias as collab_alias, cu.username as collab_username,
        cu.avatar_url as collab_avatar, cu.kyc_status as collab_kyc
      FROM post_bookmarks pb
      JOIN posts p ON p.id = pb.post_id
      JOIN users u ON u.id = p.author_id
      LEFT JOIN users cu ON cu.id = p.collab_user_id
      WHERE pb.user_id = ? AND COALESCE(p.is_deleted, 0) = 0
      ORDER BY pb.created_at DESC
      LIMIT 60
    `, req.user.id);

    const savedComments = await db.all(`
      SELECT
        c.id, c.post_id, c.parent_comment_id, c.author_id, c.content, c.views_count, c.created_at,
        u.display_alias as author_alias, u.username as author_username,
        u.avatar_url as author_avatar, u.kyc_status as author_kyc,
        pu.display_alias as post_author_alias, pu.username as post_author_username,
        p.content as post_content,
        (SELECT COUNT(*) FROM comment_likes cl WHERE cl.comment_id = c.id) as likes_count,
        EXISTS(SELECT 1 FROM comment_likes cl WHERE cl.comment_id = c.id AND cl.user_id = ?) as liked_by_me
      FROM comment_bookmarks cb
      JOIN post_comments c ON c.id = cb.comment_id
      JOIN users u ON u.id = c.author_id
      JOIN posts p ON p.id = c.post_id
      JOIN users pu ON pu.id = p.author_id
      WHERE cb.user_id = ?
      ORDER BY cb.created_at DESC
      LIMIT 60
    `, req.user.id, req.user.id);

    res.json({
      posts: await hydratePosts(db, rows, req.user.id, getMediaOrigin(req)),
      comments: savedComments.map((c) => ({ ...c, liked_by_me: Boolean(c.liked_by_me), bookmarked_by_me: true })),
    });
  });

  app.post('/api/posts/:id/like', requireAuth, async (req, res) => {
    const post = await db.get('SELECT id, author_id, post_type, original_post_id FROM posts WHERE id = ?', req.params.id);
    if (!post) return res.status(404).json({ error: 'Post not found.' });
    const targetId = post.post_type === 'REPOST' && post.original_post_id ? post.original_post_id : post.id;
    const target = await db.get('SELECT id, author_id FROM posts WHERE id = ?', targetId);
    if (!target) return res.status(404).json({ error: 'Original post not found.' });

    const existing = await db.get('SELECT 1 FROM post_likes WHERE user_id = ? AND post_id = ?', req.user.id, targetId);
    if (existing) {
      await db.run('DELETE FROM post_likes WHERE user_id = ? AND post_id = ?', req.user.id, targetId);
      return res.json({ liked: false });
    }
    await db.run('INSERT INTO post_likes (user_id, post_id, created_at) VALUES (?, ?, ?)', req.user.id, targetId, new Date().toISOString());
    void applyPositiveEngagementSignal(db, req.user.id, targetId, 1.5);
    await createNotification(db, {
      userId: target.author_id,
      actorId: req.user.id,
      type: 'LIKE',
      title: 'Post Liked',
      body: `${req.user.display_alias} (@${req.user.username}) liked your post.`,
      targetId,
    });
    res.json({ liked: true });
  });

  app.post('/api/posts/:id/repost', requireAuth, async (req, res) => {
    const post = await db.get('SELECT id, author_id, post_type, original_post_id FROM posts WHERE id = ?', req.params.id);
    if (!post) return res.status(404).json({ error: 'Post not found.' });
    const targetId = post.post_type === 'REPOST' && post.original_post_id ? post.original_post_id : post.id;
    const target = await db.get('SELECT id, author_id FROM posts WHERE id = ?', targetId);
    if (!target) return res.status(404).json({ error: 'Original post not found.' });

    const existing = await db.get(`SELECT id FROM posts WHERE author_id = ? AND post_type = 'REPOST' AND original_post_id = ?`, req.user.id, targetId);
    if (existing) {
      await db.run('DELETE FROM posts WHERE id = ?', existing.id);
      return res.json({ reposted: false });
    }

    const id = generateId();
    await db.run(`
      INSERT INTO posts (id, author_id, content, media_url, post_type, original_post_id, collab_user_id, location_tag, created_at)
      VALUES (?, ?, '', '', 'REPOST', ?, NULL, '', ?)
    `, id, req.user.id, targetId, new Date().toISOString());

    await createNotification(db, {
      userId: target.author_id,
      actorId: req.user.id,
      type: 'REPOST',
      title: 'New Repost',
      body: `${req.user.display_alias} (@${req.user.username}) reposted your post.`,
      targetId,
    });
    res.status(201).json({ reposted: true, id });
  });

  // Edit own post (strictly within 15 minutes of posting — supports text, media add/remove/replace, and layout)
  app.patch('/api/posts/:id', requireAuth, async (req, res) => {
    const post = await db.get('SELECT id, author_id, post_type, media_items, media_url, media_layout, quoted_post_id, created_at FROM posts WHERE id = ?', req.params.id);
    if (!post) return res.status(404).json({ error: 'Post not found.' });
    if (post.author_id !== req.user.id) {
      return res.status(403).json({ error: 'You can only edit your own posts.' });
    }
    if (post.post_type === 'REPOST') {
      return res.status(400).json({ error: 'Reposts cannot be edited.' });
    }
    const elapsedMs = Date.now() - new Date(post.created_at).getTime();
    if (elapsedMs > 15 * 60 * 1000) {
      return res.status(403).json({
        error: 'This post can no longer be edited (15-minute edit window has passed).',
        code: 'EDIT_WINDOW_EXPIRED',
      });
    }

    const nextContent = String(req.body?.content ?? '').trim().slice(0, 500);
    const hasMediaUpdate = Array.isArray(req.body?.mediaItems);
    const existingMedia = parseMediaItems(post.media_items, post.media_url);
    const existingUrlSet = new Set(existingMedia.map((m) => m.url));

    let finalMedia = existingMedia;
    if (hasMediaUpdate) {
      const incoming = req.body.mediaItems.slice(0, 6);
      const validated = [];
      for (const item of incoming) {
        if (!item || typeof item.url !== 'string' || !item.url) continue;
        const type = item.type === 'video' ? 'video' : 'image';
        // Skip re-scanning already-saved media URLs; scan any newly uploaded media
        if (!existingUrlSet.has(item.url)) {
          if (type === 'image') {
            const verdict = await inspectImagePayloadStrong(item.url, {
              context: 'post',
              requireFace: false,
              clientAudit: item.audit || null,
            });
            if (!verdict.ok) {
              return res.status(422).json({ error: verdict.error, code: verdict.code });
            }
          } else {
            const verdict = await inspectVideoPayloadStrong(item.url, { clientAudit: item.audit || null });
            if (!verdict.ok) {
              return res.status(422).json({ error: verdict.error, code: verdict.code });
            }
          }
        }
        validated.push({ type, url: item.url });
      }
      finalMedia = validated;
    }

    if (!nextContent && finalMedia.length === 0 && !post.quoted_post_id) {
      return res.status(400).json({ error: 'Add text or at least one photo/video.' });
    }

    const allowedLayouts = new Set(['grid', 'carousel']);
    const nextLayout = allowedLayouts.has(req.body?.mediaLayout)
      ? req.body.mediaLayout
      : post.media_layout === 'carousel'
        ? 'carousel'
        : 'grid';
    const firstImage = finalMedia.find((m) => m.type === 'image')?.url || '';
    const nextMediaUrl = firstImage.startsWith('http') ? firstImage : '';

    let nextLinkPreviewJson = null;
    if (req.body?.marketChart && typeof req.body.marketChart === 'object' && req.body.marketChart.symbol) {
      const mcSym = String(req.body.marketChart.symbol).replace(/^\$/, '').toUpperCase().slice(0, 12);
      const mcMode = req.body.marketChart.mode === 'suppressed' ? 'suppressed' : 'chart';
      if (mcSym) {
        nextLinkPreviewJson = JSON.stringify({ kind: 'market_chart', symbol: mcSym, mode: mcMode });
      }
    } else if (req.body?.suppressLinkPreview) {
      nextLinkPreviewJson = JSON.stringify({ kind: 'suppressed' });
    } else if (finalMedia.length === 0 && nextContent) {
      const extPreview = await extractExternalLinkPreview(nextContent);
      if (extPreview) nextLinkPreviewJson = JSON.stringify(extPreview);
    }

    const now = new Date().toISOString();
    await db.run(`
      UPDATE posts
      SET content = ?, media_url = ?, media_items = ?, media_layout = ?, link_preview_json = ?, edited_at = ?
      WHERE id = ?
    `, nextContent, nextMediaUrl, JSON.stringify(finalMedia), nextLayout, nextLinkPreviewJson, now, post.id);

    // Re-sync hashtags for the edited post
    await db.run('DELETE FROM post_hashtags WHERE post_id = ?', post.id);
    const hashtagMatches = nextContent.matchAll(/(?:^|[\s(])#([a-z0-9_]{2,32})/gi);
    const seenTags = new Set();
    for (const m of hashtagMatches) {
      const tag = m[1].toLowerCase();
      if (!seenTags.has(tag)) {
        seenTags.add(tag);
        await db.run('INSERT INTO post_hashtags (post_id, tag, created_at) VALUES (?, ?, ?) ON CONFLICT DO NOTHING', 
          post.id,
          tag,
          now
        );
      }
    }

    const row = await db.get(`
      SELECT
        p.*,
        u.display_alias as author_alias, u.username as author_username,
        u.avatar_url as author_avatar, u.kyc_status as author_kyc, u.precise_location as author_location,
        cu.display_alias as collab_alias, cu.username as collab_username,
        cu.avatar_url as collab_avatar, cu.kyc_status as collab_kyc
      FROM posts p
      JOIN users u ON u.id = p.author_id
      LEFT JOIN users cu ON cu.id = p.collab_user_id
      WHERE p.id = ?
    `, post.id);
    await invalidatePostPreviewCache(post.id);
    const hydratedEdit = await hydratePosts(db, [row], req.user.id, getMediaOrigin(req));
    res.json({ post: hydratedEdit[0] });
  });

  let postViewsTableEnsured = false;
  async function ensurePostViewsTable() {
    if (postViewsTableEnsured) return;
    try {
      await db.run(`
        CREATE TABLE IF NOT EXISTS post_views (
          post_id TEXT NOT NULL,
          user_id TEXT NOT NULL,
          created_at TEXT NOT NULL,
          PRIMARY KEY (post_id, user_id)
        )
      `);
      postViewsTableEnsured = true;
    } catch {
      // Ignore if already exists or handled by schema
    }
  }

  async function recordUniquePostView(targetId, viewerId, authorId) {
    if (!targetId || !viewerId || authorId === viewerId) return;
    await ensurePostViewsTable();
    try {
      const ins = await db.run(
        'INSERT INTO post_views (post_id, user_id, created_at) VALUES (?, ?, ?) ON CONFLICT (post_id, user_id) DO NOTHING',
        targetId,
        viewerId,
        new Date().toISOString()
      );
      if (ins && Number(ins.changes) > 0) {
        await db.run('UPDATE posts SET views_count = COALESCE(views_count, 0) + 1 WHERE id = ?', targetId);
      }
    } catch {
      // Never inflate views_count if post_views insert fails
    }
  }

  // Delete own post (soft-delete tombstone when replies/quotes exist so threads show X-style deleted placeholder)
  app.delete('/api/posts/:id', requireAuth, async (req, res) => {
    const post = await db.get('SELECT id, author_id, post_type FROM posts WHERE id = ?', req.params.id);
    if (!post) return res.status(404).json({ error: 'Post not found.' });
    if (post.author_id !== req.user.id) {
      return res.status(403).json({ error: 'You can only delete your own posts.' });
    }
    const [hasReply, hasQuote] =
      post.post_type === 'REPOST'
        ? [null, null]
        : await Promise.all([
            db.get('SELECT 1 FROM post_comments WHERE post_id = ? LIMIT 1', post.id),
            db.get('SELECT 1 FROM posts WHERE quoted_post_id = ? AND COALESCE(is_deleted, 0) = 0 LIMIT 1', post.id),
          ]);

    if (hasReply || hasQuote) {
      const now = new Date().toISOString();
      await db.run(
        `UPDATE posts
         SET is_deleted = 1, deleted_at = ?, content = '', media_url = '', media_items = '[]',
             link_preview_json = NULL, location_tag = ''
         WHERE id = ?`,
        now,
        post.id
      );
      await Promise.all([
        db.run("DELETE FROM posts WHERE post_type = 'REPOST' AND original_post_id = ?", post.id),
        db.run('DELETE FROM post_likes WHERE post_id = ?', post.id),
        db.run('DELETE FROM post_bookmarks WHERE post_id = ?', post.id),
        db.run('DELETE FROM post_tags WHERE post_id = ?', post.id),
        db.run('DELETE FROM post_hashtags WHERE post_id = ?', post.id),
        invalidatePostPreviewCache(post.id),
      ]);
      return res.json({ deleted: true, softDeleted: true, id: post.id });
    }

    await db.run('DELETE FROM posts WHERE id = ?', post.id);
    await invalidatePostPreviewCache(post.id);
    res.json({ deleted: true, id: post.id });
  });

  // Single Post Detail (X-style thread view) + Organic Unique Impression/View Counter
  app.get('/api/posts/:id', requireAuth, async (req, res) => {
    const raw = await db.get('SELECT id, author_id, post_type, original_post_id, COALESCE(is_deleted, 0) as is_deleted FROM posts WHERE id = ?', req.params.id);
    if (!raw) return res.status(404).json({ error: 'Post not found.' });
    const targetId = raw.post_type === 'REPOST' && raw.original_post_id ? raw.original_post_id : raw.id;

    const targetMeta =
      targetId === raw.id
        ? raw
        : await db.get('SELECT id, author_id, COALESCE(is_deleted, 0) as is_deleted FROM posts WHERE id = ?', targetId);
    if (targetMeta && !Number(targetMeta.is_deleted)) {
      await recordUniquePostView(targetId, req.user.id, targetMeta.author_id);
    }

    const row = await db.get(`
      SELECT
        p.*,
        u.display_alias as author_alias, u.username as author_username,
        u.avatar_url as author_avatar, u.kyc_status as author_kyc, u.precise_location as author_location,
        cu.display_alias as collab_alias, cu.username as collab_username,
        cu.avatar_url as collab_avatar, cu.kyc_status as collab_kyc
      FROM posts p
      JOIN users u ON u.id = p.author_id
      LEFT JOIN users cu ON cu.id = p.collab_user_id
      WHERE p.id = ?
    `, targetId);

    if (!row) return res.status(404).json({ error: 'Post not found.' });
    const [post] = await hydratePosts(db, [row], req.user.id, getMediaOrigin(req));
    res.json({ post });
  });

  app.post('/api/posts/:id/view', requireAuth, async (req, res) => {
    const raw = await db.get('SELECT id, author_id, post_type, original_post_id, COALESCE(is_deleted, 0) as is_deleted FROM posts WHERE id = ?', req.params.id);
    if (!raw) return res.status(404).json({ error: 'Post not found.' });
    const targetId = raw.post_type === 'REPOST' && raw.original_post_id ? raw.original_post_id : raw.id;
    const targetMeta =
      targetId === raw.id
        ? raw
        : await db.get('SELECT id, author_id, COALESCE(is_deleted, 0) as is_deleted FROM posts WHERE id = ?', targetId);
    if (targetMeta && !Number(targetMeta.is_deleted)) {
      await recordUniquePostView(targetId, req.user.id, targetMeta.author_id);
    }
    const updated = await db.get('SELECT views_count FROM posts WHERE id = ?', targetId);
    res.json({ views_count: updated?.views_count ?? 0 });
  });

  let postAnalyticsColsEnsured = false;
  async function ensurePostAnalyticsColumns() {
    if (postAnalyticsColsEnsured) return;
    try {
      await db.get('SELECT detail_expands, profile_visits FROM posts LIMIT 1');
      postAnalyticsColsEnsured = true;
      return;
    } catch {
      // Idempotent alter for SQLite & Postgres
    }
    for (const sql of [
      'ALTER TABLE posts ADD COLUMN detail_expands INTEGER NOT NULL DEFAULT 0',
      'ALTER TABLE posts ADD COLUMN profile_visits INTEGER NOT NULL DEFAULT 0',
    ]) {
      try {
        await db.run(sql);
      } catch {
        // ignore if already exists
      }
    }
    postAnalyticsColsEnsured = true;
  }

  app.post('/api/posts/:id/track-event', requireAuth, async (req, res) => {
    await ensurePostAnalyticsColumns();
    const event = String(req.body?.event || '').trim();
    if (event !== 'detail_expand' && event !== 'profile_visit') {
      return res.status(400).json({ error: 'Invalid event type.' });
    }
    const raw = await db.get('SELECT id, author_id, post_type, original_post_id FROM posts WHERE id = ?', req.params.id);
    if (!raw) return res.status(404).json({ error: 'Post not found.' });
    const targetId = raw.post_type === 'REPOST' && raw.original_post_id ? raw.original_post_id : raw.id;
    const targetMeta = targetId === raw.id ? raw : await db.get('SELECT id, author_id FROM posts WHERE id = ?', targetId);
    if (targetMeta && targetMeta.author_id !== req.user.id) {
      const col = event === 'detail_expand' ? 'detail_expands' : 'profile_visits';
      await db.run(`UPDATE posts SET ${col} = COALESCE(${col}, 0) + 1 WHERE id = ?`, targetId);
    }
    res.json({ ok: true });
  });

  app.get('/api/posts/:id/analytics', requireAuth, async (req, res) => {
    await ensurePostAnalyticsColumns();
    const raw = await db.get('SELECT id, post_type, original_post_id FROM posts WHERE id = ?', req.params.id);
    if (!raw) return res.status(404).json({ error: 'Post not found.' });
    const targetId = raw.post_type === 'REPOST' && raw.original_post_id ? raw.original_post_id : raw.id;

    const row = await db.get(`${baseSelect} WHERE p.id = ?`, targetId);
    if (!row) return res.status(404).json({ error: 'Post not found.' });
    if (row.author_id !== req.user.id) {
      return res.status(403).json({ error: 'You can only view analytics for your own posts.' });
    }
    const [hydrated] = await hydratePosts(db, [row], req.user.id, getMediaOrigin(req));

    const counts = await db.get(
      `SELECT
         COALESCE(views_count, 0) as impressions,
         COALESCE(detail_expands, 0) as detail_expands,
         COALESCE(profile_visits, 0) as profile_visits
       FROM posts WHERE id = ?`,
      targetId
    );
    const impressions = Number(counts?.impressions ?? hydrated?.views_count ?? 0);
    const likes = Number(hydrated?.likes_count ?? 0);
    const reposts = Number(hydrated?.reposts_count ?? 0);
    const quotes = Number(hydrated?.quotes_count ?? 0);
    const replies = Number(hydrated?.comments_count ?? 0);
    const bookmarks = Number(hydrated?.bookmarks_count ?? 0);
    const detail_expands = Number(counts?.detail_expands ?? 0);
    const profile_visits = Number(counts?.profile_visits ?? 0);
    const engagements = likes + reposts + quotes + replies + bookmarks + detail_expands + profile_visits;

    res.json({
      post: hydrated,
      analytics: {
        impressions,
        engagements,
        detail_expands,
        profile_visits,
        likes,
        reposts,
        quotes,
        replies,
        bookmarks,
      },
    });
  });

  app.get('/api/creator/studio', requireAuth, async (req, res) => {
    await ensurePostAnalyticsColumns();
    const myPostsRows = await db.all(
      `${baseSelect} WHERE p.author_id = ? AND p.post_type != 'REPOST' ORDER BY p.created_at DESC LIMIT 50`,
      req.user.id
    );
    const myPosts = await hydratePosts(db, myPostsRows, req.user.id, getMediaOrigin(req));

    const extraRow = await db.get(
      `SELECT
         COALESCE(SUM(views_count), 0) as impressions,
         COALESCE(SUM(detail_expands), 0) as detail_expands,
         COALESCE(SUM(profile_visits), 0) as profile_visits
       FROM posts WHERE author_id = ? AND post_type != 'REPOST'`,
      req.user.id
    );

    let likes = 0;
    let reposts = 0;
    let replies = 0;
    let quotes = 0;
    let bookmarks = 0;
    for (const p of myPosts) {
      likes += Number(p.likes_count || 0);
      reposts += Number(p.reposts_count || 0);
      replies += Number(p.comments_count || 0);
      quotes += Number(p.quotes_count || 0);
      bookmarks += Number(p.bookmarks_count || 0);
    }
    const impressions = Number(extraRow?.impressions || 0);
    const detail_expands = Number(extraRow?.detail_expands || 0);
    const profile_visits = Number(extraRow?.profile_visits || 0);
    const engagements = likes + reposts + replies + quotes + bookmarks + detail_expands + profile_visits;

    // Top posts by engagement across Boo (or user's own posts first) for Inspiration
    const topRows = await db.all(
      `${baseSelect}
       WHERE p.post_type != 'REPOST' AND p.subscribers_only = 0
       ORDER BY (COALESCE(p.views_count, 0) + COALESCE(p.detail_expands, 0) * 2) DESC, p.created_at DESC
       LIMIT 15`
    );
    const topPosts = await hydratePosts(db, topRows, req.user.id, getMediaOrigin(req));

    res.json({
      analytics: {
        postsCount: myPosts.length,
        impressions,
        engagements,
        detail_expands,
        profile_visits,
        likes,
        reposts,
        replies,
        quotes,
        bookmarks,
      },
      topPosts: topPosts.sort(
        (a, b) =>
          (b.likes_count + b.reposts_count * 2 + b.comments_count * 2 + (b.views_count || 0) * 0.1) -
          (a.likes_count + a.reposts_count * 2 + a.comments_count * 2 + (a.views_count || 0) * 0.1)
      ),
    });
  });

  app.post('/api/posts/:id/share-dm', requireAuth, async (req, res) => {
    const recipientId = String(req.body?.recipientId || '').trim();
    const note = String(req.body?.note || '').trim().slice(0, 300);
    if (!recipientId || recipientId === req.user.id) {
      return res.status(400).json({ error: 'Valid recipient is required.' });
    }
    const peer = await db.get('SELECT id FROM users WHERE id = ?', recipientId);
    if (!peer) return res.status(404).json({ error: 'Recipient not found.' });

    const blocked = await { get: (...a) => db.get('SELECT 1 FROM user_blocks WHERE (blocker_id = ? AND blocked_id = ?) OR (blocker_id = ? AND blocked_id = ?)', ...a), all: (...a) => db.all('SELECT 1 FROM user_blocks WHERE (blocker_id = ? AND blocked_id = ?) OR (blocker_id = ? AND blocked_id = ?)', ...a), run: (...a) => db.run('SELECT 1 FROM user_blocks WHERE (blocker_id = ? AND blocked_id = ?) OR (blocker_id = ? AND blocked_id = ?)', ...a) }.get(req.user.id, recipientId, recipientId, req.user.id);
    if (blocked) {
      return res.status(403).json({ error: 'Cannot share posts with a blocked account.' });
    }

    const raw = await db.get('SELECT id, post_type, original_post_id FROM posts WHERE id = ?', req.params.id);
    if (!raw) return res.status(404).json({ error: 'Post not found.' });
    const targetId = raw.post_type === 'REPOST' && raw.original_post_id ? raw.original_post_id : raw.id;

    const post = await db.get(`
      SELECT p.id, p.content, p.location_tag, p.media_items, p.media_url, p.subscribers_only,
             u.id as author_id, u.display_alias, u.username, u.avatar_url, u.kyc_status, u.org_verified
      FROM posts p
      JOIN users u ON u.id = p.author_id
      WHERE p.id = ?
    `, targetId);
    if (!post) return res.status(404).json({ error: 'Original post not found.' });

    const authorAffiliatedOrg = await getAffiliatedOrg(post.author_id);
    const mediaList = post.subscribers_only ? [] : parseMediaItems(post.media_items, post.media_url);
    const firstMedia = mediaList[0] || null;
    const snapshot = JSON.stringify({
      postId: post.id,
      authorAlias: post.display_alias,
      authorUsername: post.username,
      authorAvatar: post.avatar_url || '',
      authorKyc: post.kyc_status,
      authorOrgVerified: Boolean(post.org_verified),
      authorAffiliatedOrg,
      content: post.subscribers_only ? '' : post.content,
      subscribersOnly: Boolean(post.subscribers_only),
      mediaUrl: firstMedia ? firstMedia.url : '',
      mediaType: firstMedia ? firstMedia.type : '',
      mediaCount: mediaList.length,
      locationTag: post.location_tag || '',
    });

    const msgId = generateId();
    const now = new Date().toISOString();
    await db.run(`
      INSERT INTO messages (id, sender_id, recipient_id, body, media_type, media_data, duration_sec, edited_at, is_read, created_at)
      VALUES (?, ?, ?, ?, 'shared_post', ?, NULL, NULL, 0, ?)
    `, msgId, req.user.id, recipientId, encryptMessage(note), snapshot, now);

    await createNotification(db, {
      userId: recipientId,
      actorId: req.user.id,
      type: 'MESSAGE',
      title: 'Shared a Post',
      body: `${req.user.display_alias} (@${req.user.username}) shared @${post.username}'s post with you.`,
      targetId: req.user.id,
    });

    const message = await db.get('SELECT * FROM messages WHERE id = ?', msgId);
    res.status(201).json({ message: message ? { ...message, body: note } : message });
  });

  // ---------------------------------------------------------------------------
  // 1b. INFINITE-DEPTH COMMENTS & REPLIES (with views, likes, bookmarks & share)
  // ---------------------------------------------------------------------------
  app.get('/api/posts/:id/comments', requireAuth, async (req, res) => {
    const post = await db.get('SELECT id, post_type, original_post_id FROM posts WHERE id = ?', req.params.id);
    if (!post) return res.status(404).json({ error: 'Post not found.' });
    const targetId = post.post_type === 'REPOST' && post.original_post_id ? post.original_post_id : post.id;

    await db.run('UPDATE post_comments SET views_count = views_count + 1 WHERE post_id = ?', targetId);

    const rows = await db.all(`
      SELECT
        c.id, c.post_id, c.parent_comment_id, c.author_id, c.content, c.media_items, c.views_count, c.created_at,
        u.display_alias as author_alias, u.username as author_username,
        u.avatar_url as author_avatar, u.kyc_status as author_kyc, u.org_verified as author_org_verified,
        (SELECT COUNT(*) FROM comment_likes cl WHERE cl.comment_id = c.id) as likes_count,
        (SELECT COUNT(*) FROM comment_bookmarks cb WHERE cb.comment_id = c.id) as bookmarks_count,
        (SELECT COUNT(*) FROM posts p2 WHERE p2.original_comment_id = c.id OR p2.quoted_comment_id = c.id) as reposts_count,
        EXISTS(SELECT 1 FROM comment_likes cl WHERE cl.comment_id = c.id AND cl.user_id = ?) as liked_by_me,
        EXISTS(SELECT 1 FROM comment_bookmarks cb WHERE cb.comment_id = c.id AND cb.user_id = ?) as bookmarked_by_me,
        EXISTS(SELECT 1 FROM posts p3 WHERE p3.author_id = ? AND p3.post_type = 'REPOST' AND p3.original_comment_id = c.id) as reposted_by_me
      FROM post_comments c
      JOIN users u ON u.id = c.author_id
      WHERE c.post_id = ?
      ORDER BY c.created_at ASC
    `, req.user.id, req.user.id, req.user.id, targetId);

    const uniqueAuthorIds = [...new Set(rows.map((r) => r.author_id).filter(Boolean))];
    const affMap = new Map();
    if (uniqueAuthorIds.length > 0) {
      const ph = uniqueAuthorIds.map(() => '?').join(',');
      const affRows = await db.all(
        `SELECT oa.affiliate_user_id, oa.role_label, o.id, o.display_alias, o.username, o.avatar_url
         FROM organization_affiliations oa
         JOIN users o ON o.id = oa.org_user_id
         WHERE oa.affiliate_user_id IN (${ph}) AND o.org_verified = 1`,
        ...uniqueAuthorIds
      );
      for (const a of affRows) {
        if (!affMap.has(a.affiliate_user_id)) {
          affMap.set(a.affiliate_user_id, {
            id: a.id,
            display_alias: a.display_alias,
            username: a.username,
            avatar_url: a.avatar_url,
            role_label: a.role_label || '',
          });
        }
      }
    }

    const commentIds = rows.map((r) => r.id).filter(Boolean);
    const commentPollMap = new Map();
    const commentPollVotesMap = new Map();
    const myCommentPollVoteMap = new Map();
    if (commentIds.length > 0) {
      const cIn = commentIds.map(() => '?').join(', ');
      const [cPolls, cVoteCounts, cMyVotes] = await Promise.all([
        db.all(`SELECT comment_id, options_json, ends_at FROM comment_polls WHERE comment_id IN (${cIn})`, ...commentIds).catch(() => []),
        db.all(`SELECT comment_id, option_id, COUNT(*) as c FROM comment_poll_votes WHERE comment_id IN (${cIn}) GROUP BY comment_id, option_id`, ...commentIds).catch(() => []),
        db.all(`SELECT comment_id, option_id FROM comment_poll_votes WHERE user_id = ? AND comment_id IN (${cIn})`, req.user.id, ...commentIds).catch(() => []),
      ]);
      for (const p of cPolls) commentPollMap.set(p.comment_id, p);
      for (const v of cVoteCounts) {
        if (!commentPollVotesMap.has(v.comment_id)) commentPollVotesMap.set(v.comment_id, new Map());
        commentPollVotesMap.get(v.comment_id).set(v.option_id, Number(v.c || 0));
      }
      for (const mv of cMyVotes) myCommentPollVoteMap.set(mv.comment_id, mv.option_id);
    }

    const buildCommentPoll = (commentId) => {
      const rawPoll = commentPollMap.get(commentId);
      if (!rawPoll) return null;
      let opts = [];
      try {
        opts = JSON.parse(rawPoll.options_json || '[]');
      } catch {
        opts = [];
      }
      if (!Array.isArray(opts) || opts.length === 0) return null;
      const counts = commentPollVotesMap.get(commentId) || new Map();
      let totalVotes = 0;
      for (const opt of opts) totalVotes += counts.get(opt.id) || 0;
      const endsAtMs = new Date(rawPoll.ends_at).getTime();
      const isEnded = Number.isFinite(endsAtMs) ? endsAtMs <= Date.now() : false;
      return {
        options: opts.map((opt) => {
          const votes = counts.get(opt.id) || 0;
          return {
            id: opt.id,
            label: opt.label,
            ...(opt.image_url ? { image_url: opt.image_url } : {}),
            votes,
            pct: totalVotes > 0 ? Math.round((votes / totalVotes) * 100) : 0,
          };
        }),
        total_votes: totalVotes,
        my_vote: myCommentPollVoteMap.get(commentId) || null,
        ends_at: rawPoll.ends_at,
        is_ended: isEnded,
      };
    };

    const comments = rows.map((r) => ({
      ...r,
      author_org_verified: Boolean(r.author_org_verified),
      author_affiliated_org: affMap.get(r.author_id) || null,
      media_items: parseMediaItems(r.media_items, ''),
      poll: buildCommentPoll(r.id),
      views_count: r.views_count ?? 1,
      bookmarks_count: r.bookmarks_count ?? 0,
      reposts_count: Number(r.reposts_count ?? 0),
      liked_by_me: Boolean(r.liked_by_me),
      bookmarked_by_me: Boolean(r.bookmarked_by_me),
      reposted_by_me: Boolean(r.reposted_by_me),
    }));
    res.json({ postId: targetId, comments });
  });

  const commentMediaItemSchema = z.object({
    type: z.enum(['image', 'video']),
    url: z.string().min(10).max(8_000_000),
  });

  const createCommentSchema = z.object({
    content: z.string().max(600).optional().default(''),
    parentCommentId: z.string().nullable().optional(),
    mediaItems: z.array(commentMediaItemSchema).max(4, 'You can attach up to 4 media items per reply.').optional().default([]),
    poll: z.object({
      options: z.array(pollOptionInputSchema).min(2, 'Polls need at least 2 options.').max(4, 'Polls support up to 4 options.'),
      durationHours: z.number().int().min(1).max(168).optional().default(24),
    }).nullable().optional(),
  });

  app.post('/api/posts/:id/comments', requireAuth, async (req, res) => {
    const post = await db.get('SELECT id, author_id, post_type, original_post_id FROM posts WHERE id = ?', req.params.id);
    if (!post) return res.status(404).json({ error: 'Post not found.' });
    const targetId = post.post_type === 'REPOST' && post.original_post_id ? post.original_post_id : post.id;
    const targetPost = await db.get('SELECT id, author_id, content, reply_policy, COALESCE(is_deleted, 0) as is_deleted FROM posts WHERE id = ?', targetId);
    if (!targetPost) return res.status(404).json({ error: 'Original post not found.' });
    if (Number(targetPost.is_deleted) === 1) {
      return res.status(410).json({ error: 'This post was deleted by the post author. Replies are disabled.' });
    }

    // Enforce "Who can reply?" policy (post author can always reply)
    const replyPolicy = targetPost.reply_policy || 'everyone';
    if (targetPost.author_id !== req.user.id && replyPolicy !== 'everyone') {
      if (replyPolicy === 'verified') {
        const isVerified = req.user.kyc_status === 'VERIFIED' || Boolean(req.user.org_verified);
        if (!isVerified) {
          return res.status(403).json({ error: 'Only verified accounts can reply to this post.' });
        }
      } else if (replyPolicy === 'following') {
        const follows = await db.get(
          'SELECT 1 FROM follows WHERE follower_id = ? AND target_user_id = ?',
          targetPost.author_id,
          req.user.id
        );
        if (!follows) {
          return res.status(403).json({ error: 'Only accounts the author follows can reply to this post.' });
        }
      } else if (replyPolicy === 'mentioned') {
        const handle = String(req.user.username || '').toLowerCase();
        const isMentioned = handle && new RegExp(`(?:^|[\\s(])@${handle}\\b`, 'i').test(String(targetPost.content || ''));
        const isTagged = await db.get(
          'SELECT 1 FROM post_tags WHERE post_id = ? AND tagged_user_id = ?',
          targetId,
          req.user.id
        );
        if (!isMentioned && !isTagged) {
          return res.status(403).json({ error: 'Only accounts mentioned in this post can reply.' });
        }
      } else if (replyPolicy === 'following_of_following') {
        const directFollow = await db.get(
          'SELECT 1 FROM follows WHERE follower_id = ? AND target_user_id = ?',
          targetPost.author_id,
          req.user.id
        );
        if (!directFollow) {
          const secondDegree = await db.get(
            `SELECT 1 FROM follows f1
             JOIN follows f2 ON f1.target_user_id = f2.follower_id
             WHERE f1.follower_id = ? AND f2.target_user_id = ? LIMIT 1`,
            targetPost.author_id,
            req.user.id
          );
          if (!secondDegree) {
            return res.status(403).json({ error: 'Only accounts the author follows (and who they follow) can reply.' });
          }
        }
      }
    }

    const parsed = createCommentSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid comment' });
    }

    const cleanContent = (parsed.data.content || '').trim();
    const cleanMedia = (parsed.data.mediaItems || []).map((m) => ({ type: m.type, url: m.url }));
    const poll = parsed.data.poll || null;
    let cleanPollOptions = null;
    if (poll && Array.isArray(poll.options) && poll.options.length >= 2) {
      cleanPollOptions = [];
      for (let i = 0; i < poll.options.length; i += 1) {
        const opt = poll.options[i];
        const img = String(opt.imageUrl || '').trim();
        cleanPollOptions.push({
          id: `opt_${i + 1}`,
          label: opt.label.trim(),
          ...(img ? { image_url: img } : {}),
        });
      }
    }
    if (!cleanContent && cleanMedia.length === 0 && !cleanPollOptions) {
      return res.status(400).json({ error: 'Add text, a poll, a GIF, or a photo/video to reply.' });
    }

    const parentId = parsed.data.parentCommentId || null;
    let parentComment = null;
    if (parentId) {
      parentComment = await db.get('SELECT id, post_id, author_id FROM post_comments WHERE id = ?', parentId);
      if (!parentComment || parentComment.post_id !== targetId) {
        return res.status(404).json({ error: 'Parent comment not found on this post.' });
      }
    }

    const id = generateId();
    const now = new Date().toISOString();
    await db.run(`
      INSERT INTO post_comments (id, post_id, parent_comment_id, author_id, content, media_items, views_count, created_at)
      VALUES (?, ?, ?, ?, ?, ?, 1, ?)
    `, id, targetId, parentId, req.user.id, cleanContent, JSON.stringify(cleanMedia), now);

    let createdPoll = null;
    if (cleanPollOptions && cleanPollOptions.length >= 2) {
      const durationHours = Number(poll?.durationHours || 24);
      const endsAt = new Date(Date.now() + durationHours * 3600 * 1000).toISOString();
      await db.run(
        'INSERT INTO comment_polls (comment_id, options_json, ends_at, created_at) VALUES (?, ?, ?, ?)',
        id,
        JSON.stringify(cleanPollOptions),
        endsAt,
        now
      );
      createdPoll = {
        options: cleanPollOptions.map((opt) => ({
          id: opt.id,
          label: opt.label,
          ...(opt.image_url ? { image_url: opt.image_url } : {}),
          votes: 0,
          pct: 0,
        })),
        total_votes: 0,
        my_vote: null,
        ends_at: endsAt,
        is_ended: false,
      };
    }

    const previewText = cleanContent ? cleanContent.slice(0, 70) : cleanPollOptions ? '[Poll]' : '[Media]';
    if (parentComment) {
      await createNotification(db, {
        userId: parentComment.author_id,
        actorId: req.user.id,
        type: 'REPLY',
        title: 'New Reply',
        body: `${req.user.display_alias} (@${req.user.username}) replied: ${previewText}`,
        targetId: targetId,
      });
    } else {
      await createNotification(db, {
        userId: targetPost.author_id,
        actorId: req.user.id,
        type: 'COMMENT',
        title: 'New Comment',
        body: `${req.user.display_alias} (@${req.user.username}) commented: ${previewText}`,
        targetId: targetId,
      });
    }

    const commentMentionMatches = cleanContent.matchAll(/(?:^|[\s(])@([a-z0-9_]{3,24})/gi);
    const commentNotified = new Set([
      req.user.id,
      parentComment ? parentComment.author_id : targetPost.author_id,
    ]);
    for (const m of commentMentionMatches) {
      const uname = m[1].toLowerCase();
      const mentioned = await db.get('SELECT id, allow_tags FROM users WHERE lower(username) = ?', uname);
      if (mentioned && !commentNotified.has(mentioned.id) && mentioned.allow_tags !== 0) {
        commentNotified.add(mentioned.id);
        await createNotification(db, {
          userId: mentioned.id,
          actorId: req.user.id,
          type: 'TAG',
          title: 'Tagged in a Comment',
          body: `${req.user.display_alias} (@${req.user.username}) mentioned you: ${previewText}`,
          targetId: targetId,
        });
      }
    }

    if (cleanContent.includes('@')) {
      const bgTask = processAiMentions(db, {
        postId: targetId,
        commentId: id,
        content: cleanContent,
        requester: req.user,
        geoHints: extractRequestGeoHints(req),
      }).catch(() => {});
      const vCtx = globalThis[Symbol.for('@vercel/request-context')]?.get?.();
      if (vCtx && typeof vCtx.waitUntil === 'function') {
        vCtx.waitUntil(bgTask);
      }
    }

    const created = await db.get(`
      SELECT
        c.id, c.post_id, c.parent_comment_id, c.author_id, c.content, c.media_items, c.views_count, c.created_at,
        u.display_alias as author_alias, u.username as author_username,
        u.avatar_url as author_avatar, u.kyc_status as author_kyc, u.org_verified as author_org_verified
      FROM post_comments c
      JOIN users u ON u.id = c.author_id
      WHERE c.id = ?
    `, id);

    const replyNotifSubs = await db.all(
      "SELECT subscriber_id FROM post_notification_prefs WHERE target_user_id = ? AND mode = 'posts_and_replies'",
      req.user.id
    );
    for (const sub of replyNotifSubs) {
      if (sub.subscriber_id === req.user.id || sub.subscriber_id === post.author_id) continue;
      await createNotification(db, {
        userId: sub.subscriber_id,
        actorId: req.user.id,
        type: 'REPLY',
        title: `New reply from ${req.user.display_alias}`,
        body: (created?.content || 'Replied to a post on Boo.').slice(0, 120),
        targetId: post.id,
      });
    }

    res.status(201).json({
      comment: {
        ...created,
        media_items: cleanMedia,
        poll: createdPoll,
        views_count: 1,
        likes_count: 0,
        bookmarks_count: 0,
        liked_by_me: false,
        bookmarked_by_me: false,
      },
    });
  });

  app.post('/api/comments/:id/vote', requireAuth, async (req, res) => {
    const commentId = req.params.id;
    const optionId = String(req.body?.optionId || '').trim();
    if (!optionId) return res.status(400).json({ error: 'optionId is required' });

    const pollRow = await db.get('SELECT comment_id, options_json, ends_at FROM comment_polls WHERE comment_id = ?', commentId);
    if (!pollRow) return res.status(404).json({ error: 'Poll not found' });

    const endsAtMs = new Date(pollRow.ends_at).getTime();
    if (Number.isFinite(endsAtMs) && endsAtMs <= Date.now()) {
      return res.status(400).json({ error: 'This poll has ended.' });
    }

    let opts = [];
    try {
      opts = JSON.parse(pollRow.options_json || '[]');
    } catch {
      opts = [];
    }
    if (!opts.some((o) => o.id === optionId)) {
      return res.status(400).json({ error: 'Invalid poll option' });
    }

    const existingVote = await db.get(
      'SELECT option_id FROM comment_poll_votes WHERE comment_id = ? AND user_id = ?',
      commentId,
      req.user.id
    );
    const now = new Date().toISOString();
    if (existingVote) {
      await db.run(
        'UPDATE comment_poll_votes SET option_id = ?, created_at = ? WHERE comment_id = ? AND user_id = ?',
        optionId,
        now,
        commentId,
        req.user.id
      );
    } else {
      await db.run(
        'INSERT INTO comment_poll_votes (comment_id, user_id, option_id, created_at) VALUES (?, ?, ?, ?)',
        commentId,
        req.user.id,
        optionId,
        now
      );
    }

    const countsRows = await db.all(
      'SELECT option_id, COUNT(*) as c FROM comment_poll_votes WHERE comment_id = ? GROUP BY option_id',
      commentId
    );
    const counts = new Map();
    let totalVotes = 0;
    for (const r of countsRows) {
      const c = Number(r.c || 0);
      counts.set(r.option_id, c);
      totalVotes += c;
    }

    res.json({
      poll: {
        options: opts.map((opt) => {
          const votes = counts.get(opt.id) || 0;
          return {
            id: opt.id,
            label: opt.label,
            ...(opt.image_url ? { image_url: opt.image_url } : {}),
            votes,
            pct: totalVotes > 0 ? Math.round((votes / totalVotes) * 100) : 0,
          };
        }),
        total_votes: totalVotes,
        my_vote: optionId,
        ends_at: pollRow.ends_at,
        is_ended: false,
      },
    });
  });

  app.delete('/api/comments/:id', requireAuth, async (req, res) => {
    const comment = await db.get('SELECT id, post_id, author_id FROM post_comments WHERE id = ?', req.params.id);
    if (!comment) return res.status(404).json({ error: 'Comment not found.' });

    const parentPost = await db.get('SELECT author_id FROM posts WHERE id = ?', comment.post_id);
    const canDelete = comment.author_id === req.user.id || (parentPost && parentPost.author_id === req.user.id);
    if (!canDelete) {
      return res.status(403).json({ error: 'You can only delete your own replies or comments on your posts.' });
    }

    // Collect this comment and all nested descendant reply IDs
    const allPostComments = await db.all('SELECT id, parent_comment_id FROM post_comments WHERE post_id = ?', comment.post_id);
    const toDelete = new Set([comment.id]);
    let added = true;
    while (added) {
      added = false;
      for (const row of allPostComments) {
        if (row.parent_comment_id && toDelete.has(row.parent_comment_id) && !toDelete.has(row.id)) {
          toDelete.add(row.id);
          added = true;
        }
      }
    }

    const delComment = { get: (...a) => db.get('DELETE FROM post_comments WHERE id = ?', ...a), all: (...a) => db.all('DELETE FROM post_comments WHERE id = ?', ...a), run: (...a) => db.run('DELETE FROM post_comments WHERE id = ?', ...a) };
    for (const cid of toDelete) {
      await delComment.run(cid);
    }

    res.json({ deleted: true, id: comment.id, removedCount: toDelete.size });
  });

  app.post('/api/comments/:id/like', requireAuth, async (req, res) => {
    const comment = await db.get('SELECT id, post_id, author_id FROM post_comments WHERE id = ?', req.params.id);
    if (!comment) return res.status(404).json({ error: 'Comment not found.' });

    const existing = await db.get('SELECT 1 FROM comment_likes WHERE user_id = ? AND comment_id = ?', req.user.id, comment.id);
    if (existing) {
      await db.run('DELETE FROM comment_likes WHERE user_id = ? AND comment_id = ?', req.user.id, comment.id);
      return res.json({ liked: false });
    }
    await db.run('INSERT INTO comment_likes (user_id, comment_id, created_at) VALUES (?, ?, ?)', req.user.id, comment.id, new Date().toISOString());
    res.json({ liked: true });
  });

  app.post('/api/comments/:id/repost', requireAuth, async (req, res) => {
    const comment = await db.get('SELECT id, post_id, author_id FROM post_comments WHERE id = ?', req.params.id);
    if (!comment) return res.status(404).json({ error: 'Comment not found.' });

    const existing = await db.get(
      "SELECT id FROM posts WHERE author_id = ? AND post_type = 'REPOST' AND original_comment_id = ?",
      req.user.id,
      comment.id
    );
    if (existing) {
      await db.run('DELETE FROM posts WHERE id = ?', existing.id);
      return res.json({ reposted: false });
    }

    const id = generateId();
    const now = new Date().toISOString();
    await db.run(
      `INSERT INTO posts (id, author_id, content, media_url, post_type, original_post_id, original_comment_id, collab_user_id, location_tag, created_at)
       VALUES (?, ?, '', '', 'REPOST', NULL, ?, NULL, '', ?)`,
      id,
      req.user.id,
      comment.id,
      now
    );

    if (comment.author_id !== req.user.id) {
      await createNotification(db, {
        userId: comment.author_id,
        actorId: req.user.id,
        type: 'REPOST',
        title: 'Reply Reposted',
        body: `${req.user.display_alias} (@${req.user.username}) reposted your reply.`,
        targetId: comment.post_id,
      });
    }
    res.json({ reposted: true });
  });

  app.post('/api/comments/:id/bookmark', requireAuth, async (req, res) => {
    const comment = await db.get('SELECT id FROM post_comments WHERE id = ?', req.params.id);
    if (!comment) return res.status(404).json({ error: 'Comment not found.' });

    const existing = await db.get('SELECT 1 FROM comment_bookmarks WHERE user_id = ? AND comment_id = ?', req.user.id, comment.id);
    if (existing) {
      await db.run('DELETE FROM comment_bookmarks WHERE user_id = ? AND comment_id = ?', req.user.id, comment.id);
      return res.json({ bookmarked: false });
    }
    await db.run('INSERT INTO comment_bookmarks (user_id, comment_id, created_at) VALUES (?, ?, ?)', 
      req.user.id,
      comment.id,
      new Date().toISOString()
    );
    res.json({ bookmarked: true });
  });

  // ---------------------------------------------------------------------------
  // 2. FULL PROFILE PAGE (Subscribers, Bio, Name, @username, PFP, Banner,
  //    Precise Nigeria Location, Account Created Date, Verified Status,
  //    Username Change Count, Posts / Reposts / Collabs)
  // ---------------------------------------------------------------------------
  app.get('/api/users/:id/subscriptions', requireAuth, async (req, res) => {
    const target = await db.get(`
      SELECT id, display_alias, username, show_subscriptions_public, show_subscribers_public, show_subscribing_public
      FROM users WHERE id = ? OR lower(username) = lower(?)
    `, req.params.id, req.params.id);
    if (!target) return res.status(404).json({ error: 'User not found.' });

    const isMe = target.id === req.user.id;
    const subscribersHidden = !isMe && target.show_subscribers_public === 0;
    const subscribingHidden = !isMe && target.show_subscribing_public === 0;

    const subscribers = subscribersHidden
      ? []
      : await db.all(`
          SELECT
            u.id, u.display_alias, u.username, u.avatar_url, u.kyc_status, u.precise_location, u.city, u.subscription_price_ngn,
            EXISTS(SELECT 1 FROM subscriptions s2 WHERE s2.subscriber_id = ? AND s2.target_user_id = u.id) as is_subscribed
          FROM subscriptions s
          JOIN users u ON u.id = s.subscriber_id
          WHERE s.target_user_id = ?
          ORDER BY s.created_at DESC
        `, req.user.id, target.id);

    const subscribing = subscribingHidden
      ? []
      : await db.all(`
          SELECT
            u.id, u.display_alias, u.username, u.avatar_url, u.kyc_status, u.precise_location, u.city, u.subscription_price_ngn,
            EXISTS(SELECT 1 FROM subscriptions s2 WHERE s2.subscriber_id = ? AND s2.target_user_id = u.id) as is_subscribed
          FROM subscriptions s
          JOIN users u ON u.id = s.target_user_id
          WHERE s.subscriber_id = ?
          ORDER BY s.created_at DESC
        `, req.user.id, target.id);

    res.json({
      hidden: subscribersHidden && subscribingHidden,
      subscribersHidden,
      subscribingHidden,
      subscribers: subscribers.map((u) => ({ ...u, is_subscribed: Boolean(u.is_subscribed) })),
      subscribing: subscribing.map((u) => ({ ...u, is_subscribed: Boolean(u.is_subscribed) })),
    });
  });

  app.get('/api/users/:identifier/profile', requireAuth, async (req, res) => {
    const identifier = req.params.identifier;
    const profile = await db.get(`
      SELECT
        id, role, display_alias, username, username_change_count,
        city, precise_location, bio, avatar_url, banner_url,
        show_subscriptions_public, show_subscribers_public, show_subscribing_public,
        subscription_price_ngn, kyc_status,
        is_organization, org_verified, org_name, org_registration_number, org_status, verified_at,
        website_url, profile_links, avatar_shape,
        pinned_post_id, featured_community_id,
        created_at
      FROM users
      WHERE id = ? OR lower(username) = lower(?)
    `, identifier, identifier);

    if (!profile) return res.status(404).json({ error: 'Profile not found.' });

    const baseSelect = `
      SELECT
        p.*,
        u.display_alias as author_alias, u.username as author_username,
        u.avatar_url as author_avatar, u.kyc_status as author_kyc, u.precise_location as author_location,
        cu.display_alias as collab_alias, cu.username as collab_username,
        cu.avatar_url as collab_avatar, cu.kyc_status as collab_kyc
      FROM posts p
      JOIN users u ON u.id = p.author_id
      LEFT JOIN users cu ON cu.id = p.collab_user_id
    `;

    const isMe = profile.id === req.user.id;

    const [
      subCountRow,
      subscribingCountRow,
      isSubscribedRow,
      followersCountRow,
      followingCountRow,
      isFollowingRow,
      affiliatedOrgRow,
      affiliateRows,
      healthPass,
      usernameHistory,
      ownPosts,
      reposts,
      collabs,
      replyRows,
      likedRows,
    ] = await Promise.all([
      db.get('SELECT COUNT(*) as c FROM subscriptions WHERE target_user_id = ?', profile.id),
      db.get('SELECT COUNT(*) as c FROM subscriptions WHERE subscriber_id = ?', profile.id),
      db.get('SELECT 1 FROM subscriptions WHERE subscriber_id = ? AND target_user_id = ?', req.user.id, profile.id),
      db.get('SELECT COUNT(*) as c FROM follows WHERE target_user_id = ?', profile.id),
      db.get('SELECT COUNT(*) as c FROM follows WHERE follower_id = ?', profile.id),
      db.get('SELECT 1 FROM follows WHERE follower_id = ? AND target_user_id = ?', req.user.id, profile.id),
      db.get(`
        SELECT o.id, o.display_alias, o.org_name, o.username, o.avatar_url, oa.role_label
        FROM organization_affiliations oa
        JOIN users o ON o.id = oa.org_user_id
        WHERE oa.affiliate_user_id = ? AND o.org_verified = 1
        LIMIT 1
      `, profile.id).catch(() => null),
      db.all(`
        SELECT
          u.id, u.display_alias, u.username, u.avatar_url, u.bio, u.kyc_status,
          u.org_verified, u.role, oa.role_label,
          EXISTS(SELECT 1 FROM follows f WHERE f.follower_id = ? AND f.target_user_id = u.id) as is_following
        FROM organization_affiliations oa
        JOIN users u ON u.id = oa.affiliate_user_id
        WHERE oa.org_user_id = ? AND u.kyc_status = 'VERIFIED'
        ORDER BY oa.created_at ASC
        LIMIT 60
      `, req.user.id, profile.id).catch(() => []),
      db.get(`
        SELECT hp.pass_token, hp.status, hp.screened_at, hp.expires_at, l.name as lab_name
        FROM health_passes hp
        JOIN accredited_labs l ON l.id = hp.lab_id
        WHERE hp.user_id = ?
        ORDER BY hp.screened_at DESC LIMIT 1
      `, profile.id).catch(() => null),
      db.all(`
        SELECT old_username, new_username, changed_at
        FROM username_history
        WHERE user_id = ?
        ORDER BY changed_at DESC LIMIT 100
      `, profile.id).catch(() => []),
      db.all(`${baseSelect} WHERE COALESCE(p.is_deleted, 0) = 0 AND p.author_id = ? AND p.post_type = 'POST' ORDER BY p.created_at DESC`, profile.id),
      db.all(`${baseSelect} WHERE COALESCE(p.is_deleted, 0) = 0 AND p.author_id = ? AND p.post_type = 'REPOST' ORDER BY p.created_at DESC`, profile.id),
      db.all(`${baseSelect} WHERE COALESCE(p.is_deleted, 0) = 0 AND p.post_type = 'COLLAB' AND (p.author_id = ? OR p.collab_user_id = ?) ORDER BY p.created_at DESC`, profile.id, profile.id),
      db.all(`
        SELECT
          c.id, c.post_id, c.parent_comment_id, c.content, c.views_count, c.created_at,
          COALESCE(p.is_deleted, 0) as post_is_deleted,
          CASE WHEN COALESCE(p.is_deleted, 0) = 1 THEN '' ELSE p.content END as post_content,
          pu.display_alias as post_author_alias,
          pu.username as post_author_username,
          (SELECT COUNT(*) FROM post_comments c2 WHERE c2.parent_comment_id = c.id) as replies_count,
          (SELECT COUNT(*) FROM comment_likes cl WHERE cl.comment_id = c.id) as likes_count,
          EXISTS(SELECT 1 FROM comment_likes cl WHERE cl.comment_id = c.id AND cl.user_id = ?) as liked_by_me,
          EXISTS(SELECT 1 FROM comment_bookmarks cb WHERE cb.comment_id = c.id AND cb.user_id = ?) as bookmarked_by_me
        FROM post_comments c
        JOIN posts p ON p.id = c.post_id
        JOIN users pu ON pu.id = p.author_id
        WHERE c.author_id = ?
        ORDER BY c.created_at DESC
        LIMIT 40
      `, req.user.id, req.user.id, profile.id),
      isMe
        ? db.all(`
            ${baseSelect}
            JOIN post_likes pl ON pl.post_id = p.id
            WHERE pl.user_id = ? AND COALESCE(p.is_deleted, 0) = 0
            ORDER BY pl.created_at DESC
            LIMIT 50
          `, profile.id)
        : Promise.resolve([]),
    ]);

    const subscribersCount = Number(subCountRow?.c || 0);
    const subscribingCount = Number(subscribingCountRow?.c || 0);
    const isSubscribed = Boolean(isSubscribedRow);
    const followersCount = Number(followersCountRow?.c || 0);
    const followingCount = Number(followingCountRow?.c || 0);
    const isFollowing = Boolean(isFollowingRow);
    const affiliatedOrg = affiliatedOrgRow
      ? {
          id: affiliatedOrgRow.id,
          display_alias: affiliatedOrgRow.org_name || affiliatedOrgRow.display_alias,
          username: affiliatedOrgRow.username,
          avatar_url: affiliatedOrgRow.avatar_url || '',
          role_label: affiliatedOrgRow.role_label || '',
        }
      : null;
    const affiliates = (affiliateRows || []).map((a) => ({
      ...a,
      org_verified: Boolean(a.org_verified),
      is_following: Boolean(a.is_following),
    }));
    const replies = replyRows.map((r) => ({
      ...r,
      post_is_deleted: Boolean(r.post_is_deleted),
      views_count: r.views_count ?? 1,
      liked_by_me: Boolean(r.liked_by_me),
      bookmarked_by_me: Boolean(r.bookmarked_by_me),
    }));

    const [posts, hydratedReposts, hydratedCollabs, likes] = await Promise.all([
      hydratePosts(db, ownPosts, req.user.id, getMediaOrigin(req)),
      hydratePosts(db, reposts, req.user.id, getMediaOrigin(req)),
      hydratePosts(db, collabs, req.user.id, getMediaOrigin(req)),
      isMe ? hydratePosts(db, likedRows, req.user.id, getMediaOrigin(req)) : Promise.resolve([]),
    ]);

    // "Followed by": people I follow who also follow this profile
    const knownFollowerRows = isMe
      ? []
      : await db.all(`
          SELECT u.id, u.display_alias, u.username, u.avatar_url
          FROM follows f_target
          JOIN follows f_me ON f_me.target_user_id = f_target.follower_id AND f_me.follower_id = ?
          JOIN users u ON u.id = f_target.follower_id
          WHERE f_target.target_user_id = ? AND u.id != ?
          ORDER BY f_target.created_at DESC
          LIMIT 50
        `, req.user.id, profile.id, req.user.id);

    let profileLinks = [];
    try {
      const parsedLinks = JSON.parse(profile.profile_links || '[]');
      if (Array.isArray(parsedLinks)) profileLinks = parsedLinks.slice(0, 5);
    } catch {
      profileLinks = [];
    }

    const [postNotifPref, followsMeRow] = isMe
      ? [null, null]
      : await Promise.all([
          db.get(
            'SELECT mode FROM post_notification_prefs WHERE subscriber_id = ? AND target_user_id = ?',
            req.user.id,
            profile.id
          ),
          db.get(
            'SELECT 1 FROM follows WHERE follower_id = ? AND target_user_id = ?',
            profile.id,
            req.user.id
          ),
        ]);

    let featuredCommunity = null;
    if (profile.featured_community_id) {
      const fc = await db.get(
        `SELECT c.id, c.slug, c.name, c.description, c.avatar_url,
                (SELECT COUNT(*) FROM community_members m WHERE m.community_id = c.id AND m.status = 'active') as member_count
         FROM communities c
         JOIN community_members cm ON cm.community_id = c.id AND cm.user_id = ? AND cm.status = 'active'
         WHERE c.id = ?`,
        profile.id,
        profile.featured_community_id
      ).catch(() => null);
      if (fc) {
        const origin = getPublicOrigin(req);
        featuredCommunity = {
          id: fc.id,
          slug: fc.slug,
          name: fc.name,
          description: fc.description || '',
          avatar_url:
            fc.avatar_url && fc.avatar_url.startsWith('data:')
              ? `${origin}/api/communities/${fc.id}/avatar`
              : fc.avatar_url || '',
          member_count: Number(fc.member_count || 1),
        };
      }
    }

    const orderedPosts = profile.pinned_post_id
      ? [
          ...posts.filter((p) => p.id === profile.pinned_post_id).map((p) => ({ ...p, is_pinned_to_profile: true })),
          ...posts.filter((p) => p.id !== profile.pinned_post_id),
        ]
      : posts;

    res.json({
      profile: {
        ...profile,
        is_organization: Boolean(profile.is_organization),
        org_verified: Boolean(profile.org_verified),
        verified_at: profile.verified_at || (profile.kyc_status === 'VERIFIED' ? profile.created_at : null),
        subscribers_count: subscribersCount,
        subscribing_count: subscribingCount,
        is_subscribed: isSubscribed,
        subscriptions_enabled: Boolean(profile.subscriptions_enabled),
        followers_count: followersCount,
        following_count: followingCount,
        is_following: isFollowing,
        follows_me: Boolean(followsMeRow),
        website_url: profile.website_url || '',
        profile_links: profileLinks,
        avatar_shape: profile.avatar_shape || 'auto',
        pinned_post_id: profile.pinned_post_id || null,
        featured_community: featuredCommunity,
        known_followers_count: knownFollowerRows.length,
        known_followers: knownFollowerRows.slice(0, 3),
        post_notification_mode: postNotifPref?.mode || 'off',
        affiliated_org: affiliatedOrg,
        affiliates,
        health_pass: healthPass || null,
        username_history: usernameHistory,
      },
      posts: orderedPosts,
      replies,
      reposts: hydratedReposts,
      collabs: hydratedCollabs,
      likes,
    });
  });

  app.post('/api/posts/:id/pin', requireAuth, async (req, res) => {
    const post = await db.get('SELECT id, author_id FROM posts WHERE id = ?', req.params.id);
    if (!post) return res.status(404).json({ error: 'Post not found.' });
    if (post.author_id !== req.user.id) {
      return res.status(403).json({ error: 'You can only pin your own posts.' });
    }
    await db.run('UPDATE users SET pinned_post_id = ? WHERE id = ?', post.id, req.user.id);
    res.json({ pinned_post_id: post.id });
  });

  app.delete('/api/posts/:id/pin', requireAuth, async (req, res) => {
    await db.run(
      'UPDATE users SET pinned_post_id = NULL WHERE id = ? AND pinned_post_id = ?',
      req.user.id,
      req.params.id
    );
    res.json({ pinned_post_id: null });
  });

  app.put('/api/profile/featured-community', requireAuth, async (req, res) => {
    const communityId = typeof req.body?.communityId === 'string' ? req.body.communityId.trim() : '';
    if (!communityId) {
      await db.run('UPDATE users SET featured_community_id = NULL WHERE id = ?', req.user.id);
      return res.json({ featured_community_id: null });
    }
    const mem = await db.get(
      "SELECT status FROM community_members WHERE community_id = ? AND user_id = ? AND status = 'active'",
      communityId,
      req.user.id
    );
    if (!mem) {
      return res.status(403).json({ error: 'You must be an active member of this community to feature it.' });
    }
    await db.run('UPDATE users SET featured_community_id = ? WHERE id = ?', communityId, req.user.id);
    res.json({ featured_community_id: communityId });
  });

  app.put('/api/users/:id/post-notifications', requireAuth, async (req, res) => {
    const targetId = req.params.id;
    if (targetId === req.user.id) {
      return res.status(400).json({ error: 'Cannot set post notifications for yourself.' });
    }
    const mode = String(req.body?.mode || 'off');
    if (!['off', 'all_posts', 'posts_and_replies'].includes(mode)) {
      return res.status(400).json({ error: 'Invalid notification mode.' });
    }
    const target = await db.get('SELECT id FROM users WHERE id = ?', targetId);
    if (!target) return res.status(404).json({ error: 'User not found.' });

    const now = new Date().toISOString();
    if (mode === 'off') {
      await db.run(
        'DELETE FROM post_notification_prefs WHERE subscriber_id = ? AND target_user_id = ?',
        req.user.id,
        targetId
      );
    } else {
      const existing = await db.get(
        'SELECT id FROM post_notification_prefs WHERE subscriber_id = ? AND target_user_id = ?',
        req.user.id,
        targetId
      );
      if (existing) {
        await db.run(
          'UPDATE post_notification_prefs SET mode = ?, updated_at = ? WHERE id = ?',
          mode,
          now,
          existing.id
        );
      } else {
        await db.run(
          'INSERT INTO post_notification_prefs (id, subscriber_id, target_user_id, mode, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)',
          generateId(),
          req.user.id,
          targetId,
          mode,
          now,
          now
        );
      }
    }
    res.json({ mode });
  });

  const mediaAuditSchema = z.object({
    isAiGenerated: z.boolean().optional(),
    reason: z.string().max(240).optional(),
    aiScore: z.number().optional(),
    hasCameraExif: z.boolean().optional(),
    faceVerified: z.boolean().optional(),
    faceMethod: z.string().max(60).optional(),
  }).optional();

  const updateProfileSchema = z.object({
    displayAlias: z
      .string()
      .trim()
      .max(80, 'Display name is too long')
      .refine((v) => {
        const visible = v.replace(/:[a-z0-9_+-]{2,32}:/gi, 'X');
        return visible.length >= 2 && visible.length <= 20;
      }, 'Display name must be 2–20 characters')
      .optional(),
    username: z.string().regex(USERNAME_REGEX, 'Username must be 3-15 lowercase letters, numbers, or underscores').optional(),
    bio: z.string().max(300).optional(),
    location: z.string().max(80).optional(),
    preciseLocation: z.string().max(80).optional(),
    avatarUrl: z.string().max(5_000_000).optional(),
    bannerUrl: z.string().max(5_000_000).optional(),
    websiteUrl: z.string().max(200).optional(),
    profileLinks: z.array(z.object({
      label: z.string().max(30).optional(),
      url: z.string().max(200),
    })).max(4).optional(),
    avatarShape: z.enum(['auto', 'circle', 'square']).optional(),
    avatarAudit: mediaAuditSchema,
    bannerAudit: mediaAuditSchema,
  });

  app.patch('/api/profile', requireAuth, async (req, res) => {
    const parsed = updateProfileSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid profile update' });
    }
    const d = parsed.data;
    const current = await db.get('SELECT * FROM users WHERE id = ?', req.user.id);

    // Inspect new profile picture for AI generation (any picture allowed as PFP)
    if (d.avatarUrl !== undefined && d.avatarUrl.trim() !== current.avatar_url) {
      const verdict = await inspectImagePayloadStrong(d.avatarUrl.trim(), {
        context: 'avatar',
        requireFace: false,
        clientAudit: d.avatarAudit || null,
      });
      if (!verdict.ok) {
        return res.status(422).json({ error: verdict.error, code: verdict.code });
      }
    }

    // Inspect new profile banner for AI generation
    if (d.bannerUrl !== undefined && d.bannerUrl.trim() !== current.banner_url) {
      const verdict = await inspectImagePayloadStrong(d.bannerUrl.trim(), {
        context: 'banner',
        requireFace: false,
        clientAudit: d.bannerAudit || null,
      });
      if (!verdict.ok) {
        return res.status(422).json({ error: verdict.error, code: verdict.code });
      }
    }

    const normalizeUrl = (raw) => {
      const v = String(raw || '').trim();
      if (!v) return '';
      const withProto = /^https?:\/\//i.test(v) ? v : `https://${v}`;
      try {
        const u = new URL(withProto);
        if (!['http:', 'https:'].includes(u.protocol) || !u.hostname.includes('.')) return null;
        return u.toString().replace(/\/$/, '');
      } catch {
        return null;
      }
    };
    let nextWebsite = current.website_url || '';
    if (d.websiteUrl !== undefined) {
      const n = normalizeUrl(d.websiteUrl);
      if (n === null) return res.status(400).json({ error: 'Enter a valid website link (e.g. boo.ng).' });
      nextWebsite = n;
    }
    let nextLinks = current.profile_links || '[]';
    if (d.profileLinks !== undefined) {
      const clean = [];
      for (const l of d.profileLinks) {
        if (!String(l.url || '').trim()) continue;
        const n = normalizeUrl(l.url);
        if (n === null) return res.status(400).json({ error: `"${l.url}" is not a valid link.` });
        clean.push({ label: (l.label || '').trim().slice(0, 30), url: n });
      }
      nextLinks = JSON.stringify(clean);
    }
    const isOrgAccount = Boolean(current.is_organization) || Boolean(current.org_verified);
    const nextShape = d.avatarShape !== undefined && isOrgAccount ? d.avatarShape : (current.avatar_shape || 'auto');

    let nextUsername = current.username;
    let nextChangeCount = current.username_change_count;

    if (d.username && d.username.toLowerCase() !== current.username.toLowerCase()) {
      const normalized = d.username.toLowerCase();
      const taken = await db.get('SELECT id FROM users WHERE lower(username) = ? AND id != ?', normalized, req.user.id);
      if (taken) {
        return res.status(409).json({ error: 'That @username is already taken.' });
      }
      nextUsername = normalized;
      nextChangeCount = current.username_change_count + 1;
      await db.run(`
        INSERT INTO username_history (id, user_id, old_username, new_username, changed_at)
        VALUES (?, ?, ?, ?, ?)
      `, generateId(), req.user.id, current.username, nextUsername, new Date().toISOString());
    }

    const hasLocationUpdate = d.preciseLocation !== undefined || d.location !== undefined;
    const rawLocation = d.preciseLocation !== undefined ? d.preciseLocation : d.location;
    const nextPreciseLocation = hasLocationUpdate
      ? String(rawLocation || '').trim().slice(0, 80)
      : current.precise_location;
    const nextCity = hasLocationUpdate
      ? (nextPreciseLocation ? nextPreciseLocation.split(',')[0].trim().slice(0, 80) : '')
      : current.city;

    await db.run(`
      UPDATE users
      SET display_alias = ?, username = ?, username_change_count = ?,
          bio = ?, city = ?, precise_location = ?, avatar_url = ?, banner_url = ?,
          website_url = ?, profile_links = ?, avatar_shape = ?
      WHERE id = ?
    `, 
      d.displayAlias !== undefined ? d.displayAlias.trim() : current.display_alias,
      nextUsername,
      nextChangeCount,
      d.bio !== undefined ? d.bio.trim() : current.bio,
      nextCity,
      nextPreciseLocation,
      d.avatarUrl !== undefined ? d.avatarUrl.trim() : current.avatar_url,
      d.bannerUrl !== undefined ? d.bannerUrl.trim() : current.banner_url,
      nextWebsite,
      nextLinks,
      nextShape,
      req.user.id
    );
    invalidateProfilePreviewCache(nextUsername);
    if (current.username && current.username !== nextUsername) {
      invalidateProfilePreviewCache(current.username);
    }
    cacheService.delPrefix('feed:candidates:');

    const updated = await db.get(`
      SELECT id, email, phone, role, display_alias, username, username_change_count,
             city, precise_location, bio, avatar_url, banner_url, show_location_on_posts, show_subscriptions_public, show_subscribers_public, show_subscribing_public, dob, kyc_status, created_at
      FROM users WHERE id = ?
    `, req.user.id);

    if (updated && (!updated.phone || updated.phone.startsWith('unset:'))) updated.phone = '';
    res.json({ user: updated });
  });

  // Worldwide location autocomplete (curated global places + live OpenStreetMap Nominatim lookup)
  const WORLD_LOCATIONS = [
    'New York, USA', 'New York, NY', 'Sydney, New South Wales', 'New Orleans, LA',
    'New Jersey, USA', 'Auckland, New Zealand', 'Newark, NJ', 'New Hampshire, USA',
    'New Haven, CT', 'Newark, DE', 'New Brunswick, NJ', 'Newcastle Upon Tyne, England',
    'Newton, MA', 'Newport News, VA', 'New Mexico, USA', 'New Delhi, India',
    'London, England', 'Los Angeles, CA', 'San Francisco, CA', 'Chicago, IL',
    'Miami, FL', 'Atlanta, GA', 'Houston, TX', 'Austin, TX', 'Seattle, WA',
    'Boston, MA', 'Washington, DC', 'Las Vegas, NV', 'Toronto, Canada',
    'Vancouver, Canada', 'Montreal, Canada', 'Paris, France', 'Berlin, Germany',
    'Amsterdam, Netherlands', 'Madrid, Spain', 'Barcelona, Spain', 'Rome, Italy',
    'Milan, Italy', 'Zurich, Switzerland', 'Dublin, Ireland', 'Stockholm, Sweden',
    'Tokyo, Japan', 'Osaka, Japan', 'Seoul, South Korea', 'Singapore',
    'Hong Kong', 'Bangkok, Thailand', 'Dubai, UAE', 'Abu Dhabi, UAE',
    'Riyadh, Saudi Arabia', 'Doha, Qatar', 'Istanbul, Turkey',
    'Lagos, Nigeria', 'Abuja, Nigeria', 'Port Harcourt, Nigeria', 'Ibadan, Nigeria',
    'Accra, Ghana', 'Nairobi, Kenya', 'Cape Town, South Africa', 'Johannesburg, South Africa',
    'Cairo, Egypt', 'Casablanca, Morocco', 'Kigali, Rwanda',
    'Mumbai, India', 'Bengaluru, India', 'Melbourne, Australia', 'Brisbane, Australia',
    'São Paulo, Brazil', 'Rio de Janeiro, Brazil', 'Mexico City, Mexico',
    'Buenos Aires, Argentina', 'Bogotá, Colombia', 'Kingston, Jamaica',
  ];
  const locSearchCache = new Map();

  app.get('/api/locations/search', async (req, res) => {
    const q = String(req.query.q || '').trim().slice(0, 80);
    const qLower = q.toLowerCase();
    if (!qLower) {
      return res.json({ locations: WORLD_LOCATIONS.slice(0, 15) });
    }
    const localMatches = WORLD_LOCATIONS.filter((loc) => loc.toLowerCase().includes(qLower));
    const cached = locSearchCache.get(qLower);
    if (cached && Date.now() - cached.ts < 10 * 60_000) {
      return res.json({ locations: cached.locations });
    }
    const candidates = [...localMatches];
    const seen = new Set(candidates.map((m) => m.toLowerCase()));
    const isAsciiQuery = /^[\x20-\x7E]+$/.test(q);
    const addCandidate = (label) => {
      const clean = String(label || '').replace(/\s+/g, ' ').trim();
      if (!clean) return;
      if (isAsciiQuery && !/^[\x20-\x7E\u00C0-\u024F]+$/.test(clean)) return;
      const key = clean.toLowerCase();
      if (!seen.has(key)) {
        seen.add(key);
        candidates.push(clean);
      }
    };

    if (q.length >= 2) {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 3200);
      try {
        const [photonRes, nomRes] = await Promise.allSettled([
          fetch(
            `https://photon.komoot.io/api/?q=${encodeURIComponent(q)}&lang=en&limit=14`,
            {
              signal: controller.signal,
              headers: { Accept: 'application/json' },
            }
          ),
          fetch(
            `https://nominatim.openstreetmap.org/search?format=json&addressdetails=1&accept-language=en&limit=10&q=${encodeURIComponent(q)}`,
            {
              signal: controller.signal,
              headers: { 'User-Agent': 'BooSocial/1.0 (+https://boo.ng)', Accept: 'application/json' },
            }
          ),
        ]);

        if (photonRes.status === 'fulfilled' && photonRes.value.ok) {
          const data = await photonRes.value.json().catch(() => null);
          const features = Array.isArray(data?.features) ? data.features : [];
          for (const f of features) {
            const props = f?.properties || {};
            const primary = props.city || props.town || props.village || props.name || props.state || '';
            const state = props.state && props.state !== primary ? props.state : '';
            const country = props.country && props.country !== primary && props.country !== state ? props.country : '';
            const formatted = [primary, state, country].filter(Boolean).join(', ');
            addCandidate(formatted);
          }
        }

        if (nomRes.status === 'fulfilled' && nomRes.value.ok) {
          const items = await nomRes.value.json().catch(() => null);
          if (Array.isArray(items)) {
            for (const item of items) {
              const addr = item?.address || {};
              const primary = addr.city || addr.town || addr.village || addr.municipality || addr.state || item?.name || '';
              const state = addr.state && addr.state !== primary ? addr.state : '';
              const country = addr.country && addr.country !== primary && addr.country !== state ? addr.country : '';
              const formatted = [primary, state, country].filter(Boolean).join(', ');
              addCandidate(formatted);
            }
          }
        }
      } catch {
        // Fallback silently to curated global list
      } finally {
        clearTimeout(timer);
      }
    }

    // Prioritize direct prefix / substring matches over loose matches
    candidates.sort((a, b) => {
      const al = a.toLowerCase();
      const bl = b.toLowerCase();
      const aStarts = al.startsWith(qLower) ? 0 : al.includes(qLower) ? 1 : 2;
      const bStarts = bl.startsWith(qLower) ? 0 : bl.includes(qLower) ? 1 : 2;
      return aStarts - bStarts;
    });

    const result = candidates.slice(0, 20);
    locSearchCache.set(qLower, { ts: Date.now(), locations: result });
    if (locSearchCache.size > 300) {
      const oldestKey = locSearchCache.keys().next().value;
      if (oldestKey) locSearchCache.delete(oldestKey);
    }
    return res.json({ locations: result });
  });

  // Free Follow / Unfollow toggle (Works for both Members & Creators)
  app.post('/api/users/:id/follow', requireAuth, async (req, res) => {
    const targetId = req.params.id;
    if (targetId === req.user.id) {
      return res.status(400).json({ error: 'You cannot follow your own profile.' });
    }
    const target = await db.get('SELECT id, display_alias, username FROM users WHERE id = ?', targetId);
    if (!target) return res.status(404).json({ error: 'User not found.' });

    const existing = await db.get(
      'SELECT 1 FROM follows WHERE follower_id = ? AND target_user_id = ?',
      req.user.id,
      targetId
    );
    if (existing) {
      await db.run(
        'DELETE FROM follows WHERE follower_id = ? AND target_user_id = ?',
        req.user.id,
        targetId
      );
      const count = Number((await db.get('SELECT COUNT(*) as c FROM follows WHERE target_user_id = ?', targetId))?.c || 0);
      return res.json({ following: false, followers_count: count });
    }

    const now = new Date().toISOString();
    await db.run(
      'INSERT INTO follows (follower_id, target_user_id, created_at) VALUES (?, ?, ?)',
      req.user.id,
      targetId,
      now
    );

    await createNotification(db, {
      userId: targetId,
      actorId: req.user.id,
      type: 'FOLLOW',
      title: 'New Follower',
      body: `${req.user.display_alias} (@${req.user.username}) started following you.`,
      targetId: req.user.id,
    });

    const count = Number((await db.get('SELECT COUNT(*) as c FROM follows WHERE target_user_id = ?', targetId))?.c || 0);
    res.json({ following: true, followers_count: count });
  });

  // Full Followers & Following lists for the Connections page
  app.get('/api/users/:id/follows', requireAuth, async (req, res) => {
    const target = await db.get('SELECT id FROM users WHERE id = ? OR lower(username) = lower(?)', req.params.id, req.params.id);
    if (!target) return res.status(404).json({ error: 'User not found.' });

    const [followers, following] = await Promise.all([
      db.all(`
        SELECT
          u.id, u.display_alias, u.username, u.avatar_url, u.kyc_status, u.org_verified,
          u.precise_location, u.city, u.bio, u.role, u.subscription_price_ngn,
          EXISTS(SELECT 1 FROM follows f2 WHERE f2.follower_id = ? AND f2.target_user_id = u.id) as is_following,
          EXISTS(SELECT 1 FROM subscriptions s2 WHERE s2.subscriber_id = ? AND s2.target_user_id = u.id) as is_subscribed
        FROM follows f
        JOIN users u ON u.id = f.follower_id
        WHERE f.target_user_id = ?
        ORDER BY f.created_at DESC
        LIMIT 100
      `, req.user.id, req.user.id, target.id),
      db.all(`
        SELECT
          u.id, u.display_alias, u.username, u.avatar_url, u.kyc_status, u.org_verified,
          u.precise_location, u.city, u.bio, u.role, u.subscription_price_ngn,
          EXISTS(SELECT 1 FROM follows f2 WHERE f2.follower_id = ? AND f2.target_user_id = u.id) as is_following,
          EXISTS(SELECT 1 FROM subscriptions s2 WHERE s2.subscriber_id = ? AND s2.target_user_id = u.id) as is_subscribed
        FROM follows f
        JOIN users u ON u.id = f.target_user_id
        WHERE f.follower_id = ?
        ORDER BY f.created_at DESC
        LIMIT 100
      `, req.user.id, req.user.id, target.id),
    ]);

    res.json({
      followers: followers.map((u) => ({
        ...u,
        org_verified: Boolean(u.org_verified),
        is_following: Boolean(u.is_following),
        is_subscribed: Boolean(u.is_subscribed),
      })),
      following: following.map((u) => ({
        ...u,
        org_verified: Boolean(u.org_verified),
        is_following: Boolean(u.is_following),
        is_subscribed: Boolean(u.is_subscribed),
      })),
    });
  });

  // Organization Registration (grants Shiny Diamond-Green Organization Verification Badge)
  app.post('/api/organization/register', requireAuth, async (req, res) => {
    const existing = await db.get(
      'SELECT is_organization, org_verified, org_status FROM users WHERE id = ?',
      req.user.id
    );
    if (existing && (existing.org_verified || existing.org_status === 'APPROVED')) {
      return res.status(400).json({ error: 'This account is already a verified organization and cannot re-apply.' });
    }
    if (existing && existing.org_status === 'PENDING') {
      return res.status(400).json({ error: 'Your organization verification request is already pending review.' });
    }

    const orgName = String(req.body?.orgName || '').trim();
    const registrationNumber = String(req.body?.registrationNumber || '').trim();
    if (orgName.length < 2 || orgName.length > 80) {
      return res.status(400).json({ error: 'Enter an organization name (2–80 characters).' });
    }
    if (registrationNumber.length < 3 || registrationNumber.length > 40) {
      return res.status(400).json({ error: 'Enter a valid registration / CAC number.' });
    }

    await db.run(`
      UPDATE users
      SET is_organization = 1,
          org_name = ?,
          org_registration_number = ?,
          org_status = 'PENDING',
          org_verified = 0
      WHERE id = ?
    `, orgName, registrationNumber, req.user.id);

    const updated = await db.get(`
      SELECT id, email, phone, role, display_alias, username, kyc_status,
             is_organization, org_verified, org_name, org_registration_number, org_status, verified_at, created_at
      FROM users WHERE id = ?
    `, req.user.id);

    res.json({
      user: updated,
      message: 'Organization verification request submitted. An admin will review and approve your diamond-green badge shortly.',
    });
  });

  // Manage Affiliates for Verified Organizations (target account MUST be verified first)
  app.get('/api/organization/affiliates', requireAuth, async (req, res) => {
    const rows = await db.all(`
      SELECT u.id, u.display_alias, u.username, u.avatar_url, u.kyc_status, u.bio, oa.role_label, oa.created_at
      FROM organization_affiliations oa
      JOIN users u ON u.id = oa.affiliate_user_id
      WHERE oa.org_user_id = ?
      ORDER BY oa.created_at DESC
    `, req.user.id);
    res.json({ affiliates: rows });
  });

  app.post('/api/organization/affiliates', requireAuth, async (req, res) => {
    const caller = await db.get('SELECT id, org_verified, org_name, display_alias, username FROM users WHERE id = ?', req.user.id);
    if (!caller || !caller.org_verified) {
      return res.status(403).json({ error: 'Only verified organizations can add affiliated accounts.' });
    }
    const rawHandle = String(req.body?.username || '').trim().replace(/^@/, '').toLowerCase();
    const roleLabel = String(req.body?.roleLabel || '').trim().slice(0, 60);
    if (!rawHandle) {
      return res.status(400).json({ error: 'Enter the @username of the account to affiliate.' });
    }
    const target = await db.get(
      'SELECT id, display_alias, username, avatar_url, kyc_status FROM users WHERE lower(username) = ?',
      rawHandle
    );
    if (!target) {
      return res.status(404).json({ error: `No account found with @${rawHandle}.` });
    }
    if (target.id === req.user.id) {
      return res.status(400).json({ error: 'You cannot affiliate your own organization account.' });
    }
    if (target.kyc_status !== 'VERIFIED' && !target.org_verified) {
      return res.status(400).json({
        error: `@${target.username} must be verified first before they can be affiliated with your organization.`,
      });
    }

    const existingAff = await db.get(
      'SELECT 1 FROM organization_affiliations WHERE org_user_id = ? AND affiliate_user_id = ?',
      req.user.id,
      target.id
    );
    if (!existingAff) {
      const countRow = await db.get(
        'SELECT COUNT(*) as c FROM organization_affiliations WHERE org_user_id = ?',
        req.user.id
      );
      if (Number(countRow?.c || 0) >= 20) {
        return res.status(400).json({
          error: 'Maximum of 20 affiliated accounts reached. Remove an affiliate before adding another.',
        });
      }
    }

    const now = new Date().toISOString();
    await db.run(`
      INSERT INTO organization_affiliations (org_user_id, affiliate_user_id, role_label, created_at)
      VALUES (?, ?, ?, ?)
      ON CONFLICT (org_user_id, affiliate_user_id) DO UPDATE SET role_label = excluded.role_label
    `, req.user.id, target.id, roleLabel, now);

    await createNotification(db, {
      userId: target.id,
      actorId: req.user.id,
      type: 'FOLLOW',
      title: 'Organization Affiliation',
      body: `${caller.org_name || caller.display_alias} (@${caller.username}) added you as a verified affiliate.`,
      targetId: req.user.id,
    });

    res.status(201).json({
      affiliate: {
        id: target.id,
        display_alias: target.display_alias,
        username: target.username,
        avatar_url: target.avatar_url,
        kyc_status: target.kyc_status,
        role_label: roleLabel,
      },
    });
  });

  app.patch('/api/organization/affiliates/:userId', requireAuth, async (req, res) => {
    const caller = await db.get('SELECT id, org_verified FROM users WHERE id = ?', req.user.id);
    if (!caller || !caller.org_verified) {
      return res.status(403).json({ error: 'Only verified organizations can edit affiliated accounts.' });
    }
    const roleLabel = String(req.body?.roleLabel ?? '').trim().slice(0, 60);
    const existing = await db.get(
      'SELECT 1 FROM organization_affiliations WHERE org_user_id = ? AND affiliate_user_id = ?',
      req.user.id,
      req.params.userId
    );
    if (!existing) {
      return res.status(404).json({ error: 'Affiliated account not found.' });
    }
    await db.run(
      'UPDATE organization_affiliations SET role_label = ? WHERE org_user_id = ? AND affiliate_user_id = ?',
      roleLabel,
      req.user.id,
      req.params.userId
    );
    res.json({ ok: true, userId: req.params.userId, role_label: roleLabel });
  });

  app.put('/api/organization/affiliates/reorder', requireAuth, async (req, res) => {
    const caller = await db.get('SELECT id, org_verified FROM users WHERE id = ?', req.user.id);
    if (!caller || !caller.org_verified) {
      return res.status(403).json({ error: 'Only verified organizations can reorder affiliated accounts.' });
    }
    const orderedIds = Array.isArray(req.body?.orderedUserIds)
      ? req.body.orderedUserIds.map((id) => String(id))
      : [];
    if (!orderedIds.length) {
      return res.status(400).json({ error: 'orderedUserIds is required.' });
    }
    const baseMs = Date.now();
    for (let i = 0; i < orderedIds.length; i++) {
      // Higher created_at appears first since queries sort ORDER BY oa.created_at DESC
      const ts = new Date(baseMs - i * 1000).toISOString();
      await db.run(
        'UPDATE organization_affiliations SET created_at = ? WHERE org_user_id = ? AND affiliate_user_id = ?',
        ts,
        req.user.id,
        orderedIds[i]
      );
    }
    res.json({ ok: true });
  });

  app.delete('/api/organization/affiliates/:userId', requireAuth, async (req, res) => {
    await db.run(
      'DELETE FROM organization_affiliations WHERE org_user_id = ? AND affiliate_user_id = ?',
      req.user.id,
      req.params.userId
    );
    res.json({ ok: true });
  });

  // Paid Subscribe / Unsubscribe toggle (Wallet-backed monthly subscription — Creators only)
  app.post('/api/users/:id/subscribe', requireAuth, sensitiveLimiter, async (req, res) => {
    const targetId = req.params.id;
    if (targetId === req.user.id) {
      return res.status(400).json({ error: 'You cannot subscribe to your own profile.' });
    }
    const idemp = await readWalletIdempotency(req, `subscribe:${targetId}`);
    if (idemp?.hit) return res.status(idemp.statusCode).json(idemp.payload);

    const target = await db.get('SELECT id, role, display_alias, username, subscription_price_ngn FROM users WHERE id = ?', targetId);
    if (!target) return res.status(404).json({ error: 'User not found.' });

    const runTx = async (tx) => {
      const existing = await tx.get('SELECT 1 FROM subscriptions WHERE subscriber_id = ? AND target_user_id = ?', req.user.id, targetId);
      if (existing) {
        await tx.run('DELETE FROM subscriptions WHERE subscriber_id = ? AND target_user_id = ?', req.user.id, targetId);
        const count = Number((await tx.get('SELECT COUNT(*) as c FROM subscriptions WHERE target_user_id = ?', targetId))?.c || 0);
        const payload = { subscribed: false, subscribers_count: count };
        await storeWalletIdempotency(idemp?.scopedKey, req.user.id, `subscribe:${targetId}`, 200, payload, tx);
        return { status: 200, payload };
      }

      if (target.role === 'client') {
        return {
          status: 400,
          payload: {
            error: `@${target.username} has a Member account and has not enabled subscriptions yet. You can follow them for free instead.`,
          },
        };
      }

      const priceNgn = Math.max(500, Math.round(Number(target.subscription_price_ngn || 5000)));
      const subscriberWallet = await ensureWallet(req.user.id, tx);
      await ensureWallet(targetId, tx);

      const now = new Date().toISOString();
      const debit = await tx.run(
        `UPDATE wallets
         SET available_balance_ngn = available_balance_ngn - ?, updated_at = ?
         WHERE user_id = ? AND available_balance_ngn >= ?`,
        priceNgn,
        now,
        req.user.id,
        priceNgn
      );
      if (!debit?.changes) {
        return {
          status: 402,
          payload: {
            error: `Insufficient wallet balance. You need ₦${priceNgn.toLocaleString('en-NG')} to subscribe to @${target.username}.`,
            code: 'INSUFFICIENT_BALANCE',
            requiredNgn: priceNgn,
            balanceNgn: subscriberWallet.available_balance_ngn,
          },
        };
      }

      await tx.run(
        `UPDATE wallets
         SET available_balance_ngn = available_balance_ngn + ?, updated_at = ?
         WHERE user_id = ?`,
        priceNgn,
        now,
        targetId
      );

      const expiresAt = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000).toISOString();
      const refBase = `BOO-SUB-${crypto.randomBytes(4).toString('hex').toUpperCase()}`;

      await tx.run(
        `INSERT INTO wallet_transactions (id, user_id, type, amount_ngn, status, reference, description, channel, created_at)
         VALUES (?, ?, 'TRANSFER_OUT', ?, 'COMPLETED', ?, ?, 'Subscription', ?)`,
        generateId(),
        req.user.id,
        priceNgn,
        `${refBase}-OUT`,
        `Monthly subscription to ${target.display_alias} (@${target.username})`,
        now
      );
      await tx.run(
        `INSERT INTO wallet_transactions (id, user_id, type, amount_ngn, status, reference, description, channel, created_at)
         VALUES (?, ?, 'TRANSFER_IN', ?, 'COMPLETED', ?, ?, 'Subscription', ?)`,
        generateId(),
        targetId,
        priceNgn,
        `${refBase}-IN`,
        `Paid subscriber: ${req.user.display_alias} (@${req.user.username})`,
        now
      );

      await tx.run(
        `INSERT INTO subscriptions (subscriber_id, target_user_id, amount_paid_ngn, expires_at, created_at)
         VALUES (?, ?, ?, ?, ?)`,
        req.user.id,
        targetId,
        priceNgn,
        expiresAt,
        now
      );

      const updatedSubWallet = await tx.get('SELECT available_balance_ngn FROM wallets WHERE user_id = ?', req.user.id);
      const count = Number((await tx.get('SELECT COUNT(*) as c FROM subscriptions WHERE target_user_id = ?', targetId))?.c || 0);
      const payload = {
        subscribed: true,
        subscribers_count: count,
        amount_paid_ngn: priceNgn,
        expires_at: expiresAt,
        new_balance_ngn: Number(updatedSubWallet?.available_balance_ngn ?? 0),
      };
      await storeWalletIdempotency(idemp?.scopedKey, req.user.id, `subscribe:${targetId}`, 200, payload, tx);
      return { status: 200, payload, notifyPrice: priceNgn };
    };

    const result = typeof db.transaction === 'function' ? await db.transaction(runTx) : await runTx(db);
    if (result.notifyPrice) {
      await createNotification(db, {
        userId: targetId,
        actorId: req.user.id,
        type: 'SUBSCRIBE',
        title: 'New Paid Subscriber',
        body: `${req.user.display_alias} (@${req.user.username}) paid ₦${result.notifyPrice.toLocaleString('en-NG')} to subscribe to your profile.`,
        targetId: req.user.id,
      });
    }
    return res.status(result.status).json(result.payload);
  });

  // ---------------------------------------------------------------------------
  // 3. SEARCH (Users by name, @username, Nigeria location + Posts)
  // ---------------------------------------------------------------------------
  app.get('/api/search', requireAuth, async (req, res) => {
    const rawQ = String(req.query.q || '').trim().toLowerCase();
    const q = rawQ.startsWith('@') ? rawQ.slice(1).trim() : rawQ;
    const location = String(req.query.location || '').trim().toLowerCase();
    const verifiedOnly = req.query.verifiedOnly === 'true';

    let usersSql = `
      SELECT
        u.id, u.role, u.display_alias, u.username, u.username_change_count,
        u.city, u.precise_location, u.bio, u.avatar_url, u.kyc_status, u.org_verified, u.subscription_price_ngn, u.created_at,
        (SELECT COUNT(*) FROM subscriptions s WHERE s.target_user_id = u.id) as subscribers_count,
        EXISTS(SELECT 1 FROM subscriptions s WHERE s.subscriber_id = ? AND s.target_user_id = u.id) as is_subscribed,
        (SELECT COUNT(*) FROM follows f WHERE f.target_user_id = u.id) as followers_count,
        EXISTS(SELECT 1 FROM follows f WHERE f.follower_id = ? AND f.target_user_id = u.id) as is_following,
        EXISTS(SELECT 1 FROM follows f WHERE f.follower_id = u.id AND f.target_user_id = ?) as follows_me
      FROM users u
      WHERE 1=1
    `;
    const userParams = [req.user.id, req.user.id, req.user.id];

    if (q) {
      usersSql += ` AND (lower(u.display_alias) LIKE ? OR lower(u.username) LIKE ? OR lower(u.bio) LIKE ? OR lower(u.precise_location) LIKE ?)`;
      const like = `%${q}%`;
      userParams.push(like, like, like, like);
    }
    if (location) {
      usersSql += ` AND (lower(u.city) LIKE ? OR lower(u.precise_location) LIKE ?)`;
      const locLike = `%${location}%`;
      userParams.push(locLike, locLike);
    }
    if (verifiedOnly) {
      usersSql += ` AND u.kyc_status = 'VERIFIED'`;
    }
    usersSql += ` ORDER BY CASE WHEN u.kyc_status = 'VERIFIED' THEN 0 ELSE 1 END, subscribers_count DESC LIMIT 30`;

    const users = await db.all(usersSql, ...userParams);

    let postsSql = `
      SELECT
        p.*,
        u.display_alias as author_alias, u.username as author_username,
        u.avatar_url as author_avatar, u.kyc_status as author_kyc, u.precise_location as author_location,
        cu.display_alias as collab_alias, cu.username as collab_username,
        cu.avatar_url as collab_avatar, cu.kyc_status as collab_kyc
      FROM posts p
      JOIN users u ON u.id = p.author_id
      LEFT JOIN users cu ON cu.id = p.collab_user_id
      WHERE COALESCE(p.is_deleted, 0) = 0 AND p.post_type != 'REPOST'
    `;
    const postParams = [];
    if (rawQ) {
      if (rawQ.startsWith('#') && rawQ.length > 1) {
        const cleanTag = rawQ.slice(1).replace(/[^a-z0-9_]/g, '');
        postsSql += ` AND (EXISTS (SELECT 1 FROM post_hashtags ph WHERE ph.post_id = p.id AND ph.tag = ?) OR lower(p.content) LIKE ?)`;
        postParams.push(cleanTag, `%#${cleanTag}%`);
      } else {
        postsSql += ` AND (lower(p.content) LIKE ? OR lower(p.location_tag) LIKE ? OR lower(u.display_alias) LIKE ? OR lower(u.username) LIKE ? OR EXISTS (SELECT 1 FROM post_hashtags ph WHERE ph.post_id = p.id AND ph.tag LIKE ?))`;
        const like = `%${q}%`;
        postParams.push(like, like, like, like, like);
      }
    }
    if (location) {
      postsSql += ` AND (lower(p.location_tag) LIKE ? OR lower(u.precise_location) LIKE ?)`;
      const locLike = `%${location}%`;
      postParams.push(locLike, locLike);
    }
    if (verifiedOnly) {
      postsSql += ` AND u.kyc_status = 'VERIFIED'`;
    }
    postsSql += ` ORDER BY p.created_at DESC LIMIT 30`;

    const posts = await hydratePosts(db, await db.all(postsSql, ...postParams), req.user.id, getMediaOrigin(req));
    const trendingHashtags = await db.all(`
      SELECT
        ph.tag,
        COUNT(*) as count,
        COALESCE(SUM(p.views_count), 0) as views,
        MAX(CASE WHEN p.location_tag IS NOT NULL AND trim(p.location_tag) != '' THEN p.location_tag ELSE NULL END) as top_location
      FROM post_hashtags ph
      LEFT JOIN posts p ON p.id = ph.post_id
      GROUP BY ph.tag
      ORDER BY count DESC, views DESC, MAX(ph.created_at) DESC
      LIMIT 12
    `);
    const trendingLocations = await db.all(`
      SELECT
        p.location_tag as location,
        COUNT(*) as count,
        COALESCE(SUM(p.views_count), 0) as views
      FROM posts p
      WHERE p.post_type != 'REPOST' AND p.location_tag IS NOT NULL AND trim(p.location_tag) != ''
      GROUP BY p.location_tag
      ORDER BY count DESC, views DESC, MAX(p.created_at) DESC
      LIMIT 8
    `);
    res.json({ users, posts, trendingHashtags, trendingLocations });
  });

  app.get('/api/search/suggestions', requireAuth, async (req, res) => {
    const rawQ = String(req.query.q || '').trim().toLowerCase();
    const isHashtag = rawQ.startsWith('#');
    const isMention = rawQ.startsWith('@');
    const cleanQ = (isHashtag || isMention ? rawQ.slice(1) : rawQ).trim();

    let users = [];
    if (!isHashtag) {
      if (cleanQ) {
        const prefix = `${cleanQ}%`;
        const contains = `%${cleanQ}%`;
        users = await db.all(`
          SELECT
            u.id, u.display_alias, u.username, u.avatar_url, u.kyc_status,
            u.city, u.precise_location,
            (SELECT COUNT(*) FROM subscriptions s WHERE s.target_user_id = u.id) as subscribers_count
          FROM users u
          WHERE lower(u.username) LIKE ? OR lower(u.display_alias) LIKE ? OR lower(u.precise_location) LIKE ?
          ORDER BY
            CASE
              WHEN lower(u.username) LIKE ? THEN 0
              WHEN lower(u.display_alias) LIKE ? THEN 1
              ELSE 2
            END,
            CASE WHEN u.kyc_status = 'VERIFIED' THEN 0 ELSE 1 END,
            subscribers_count DESC
          LIMIT 5
        `, contains, contains, contains, prefix, prefix);
      } else {
        users = await db.all(`
          SELECT
            u.id, u.display_alias, u.username, u.avatar_url, u.kyc_status,
            u.city, u.precise_location,
            (SELECT COUNT(*) FROM subscriptions s WHERE s.target_user_id = u.id) as subscribers_count
          FROM users u
          WHERE u.id != ?
          ORDER BY CASE WHEN u.kyc_status = 'VERIFIED' THEN 0 ELSE 1 END, subscribers_count DESC
          LIMIT 5
        `, req.user.id);
      }
    }

    let hashtags = [];
    if (!isMention) {
      if (cleanQ) {
        const cleanTag = cleanQ.replace(/[^a-z0-9_]/g, '');
        if (cleanTag) {
          hashtags = await db.all(`
            SELECT tag, COUNT(*) as count
            FROM post_hashtags
            WHERE tag LIKE ?
            GROUP BY tag
            ORDER BY CASE WHEN tag LIKE ? THEN 0 ELSE 1 END, count DESC
            LIMIT 5
          `, `%${cleanTag}%`, `${cleanTag}%`);
        }
      } else {
        hashtags = await db.all(`
          SELECT tag, COUNT(*) as count
          FROM post_hashtags
          GROUP BY tag
          ORDER BY count DESC, MAX(created_at) DESC
          LIMIT 6
        `);
      }
    }

    let locations = [];
    if (cleanQ && !isHashtag && !isMention) {
      const contains = `%${cleanQ}%`;
      const rows = await db.all(`
        SELECT DISTINCT loc FROM (
          SELECT precise_location as loc FROM users WHERE precise_location IS NOT NULL AND trim(precise_location) != ''
          UNION
          SELECT city as loc FROM users WHERE city IS NOT NULL AND trim(city) != ''
          UNION
          SELECT location_tag as loc FROM posts WHERE location_tag IS NOT NULL AND trim(location_tag) != ''
        )
        WHERE lower(loc) LIKE ?
        LIMIT 4
      `, contains);
      locations = rows.map((r) => r.loc);
    }

    res.json({ users, hashtags, locations });
  });

  // ---------------------------------------------------------------------------
  // 3b. MULTI-COLLABORATOR INVITES (UP TO 5 INVITEES + AUTHOR = 6)
  // ---------------------------------------------------------------------------
  app.get('/api/collab-invites/:draftId', requireAuth, async (req, res) => {
    const draft = await db.get('SELECT * FROM post_drafts WHERE id = ?', req.params.draftId);
    if (!draft) return res.status(404).json({ error: 'Collaboration invite not found.' });

    const invites = await db.all(
      `SELECT ci.id, ci.collaborator_id, ci.status, ci.created_at, ci.responded_at,
              u.username, u.display_alias, u.avatar_url, u.avatar_shape, u.kyc_status, u.org_verified
       FROM collab_invites ci
       JOIN users u ON u.id = ci.collaborator_id
       WHERE ci.draft_id = ?
       ORDER BY ci.created_at ASC`,
      draft.id
    );

    const isParticipant =
      draft.user_id === req.user.id || invites.some((i) => i.collaborator_id === req.user.id);
    if (!isParticipant) {
      return res.status(403).json({ error: 'Forbidden' });
    }

    const author = await db.get(
      'SELECT id, username, display_alias, avatar_url, avatar_shape, kyc_status, org_verified FROM users WHERE id = ?',
      draft.user_id
    );
    let mediaItems = [];
    try {
      mediaItems = JSON.parse(draft.media_items_json || '[]');
    } catch {}

    res.json({
      draft: {
        id: draft.id,
        status: draft.status,
        content: draft.content || '',
        media_items: Array.isArray(mediaItems) ? mediaItems : [],
        scheduled_for: draft.scheduled_for || null,
        published_post_id: draft.published_post_id || null,
        created_at: draft.created_at,
      },
      author,
      invites,
      myInvite: invites.find((i) => i.collaborator_id === req.user.id) || null,
    });
  });

  app.post('/api/collab-invites/:draftId/respond', requireAuth, async (req, res) => {
    const action = String(req.body?.action || '').toLowerCase();
    if (!['accept', 'decline'].includes(action)) {
      return res.status(400).json({ error: 'Action must be "accept" or "decline".' });
    }

    const draft = await db.get('SELECT * FROM post_drafts WHERE id = ?', req.params.draftId);
    if (!draft) return res.status(404).json({ error: 'Collaboration post not found.' });

    const myInvite = await db.get(
      'SELECT * FROM collab_invites WHERE draft_id = ? AND collaborator_id = ?',
      draft.id,
      req.user.id
    );
    if (!myInvite) {
      return res.status(403).json({ error: 'You were not invited to collaborate on this post.' });
    }

    const now = new Date().toISOString();
    const nextStatus = action === 'accept' ? 'ACCEPTED' : 'DECLINED';
    await db.run(
      'UPDATE collab_invites SET status = ?, responded_at = ? WHERE id = ?',
      nextStatus,
      now,
      myInvite.id
    );

    if (action === 'decline') {
      await createNotification(db, {
        userId: draft.user_id,
        actorId: req.user.id,
        type: 'COLLAB',
        title: 'Collaboration Declined',
        body: `@${req.user.username} declined your collaboration invite.`,
        targetId: draft.id,
      });
      return res.json({ status: 'DECLINED', published: false });
    }

    // Accepted — check if all invited collaborators have now accepted
    const remaining = await db.get(
      `SELECT COUNT(*) as c FROM collab_invites WHERE draft_id = ? AND status != 'ACCEPTED'`,
      draft.id
    );
    const allAccepted = Number(remaining?.c || 0) === 0;
    const isDueNow =
      draft.status === 'PENDING_COLLAB' ||
      (draft.status === 'SCHEDULED' && (!draft.scheduled_for || draft.scheduled_for <= now));

    if (allAccepted && isDueNow && draft.status !== 'PUBLISHED') {
      const claim = await db.run(
        `UPDATE post_drafts SET status = 'PUBLISHING', updated_at = ? WHERE id = ? AND status IN ('PENDING_COLLAB', 'SCHEDULED')`,
        now,
        draft.id
      );
      if (claim && claim.changes > 0) {
        const postId = await publishDraftRow(db, draft);
        cacheService.delPrefix('feed:candidates:');
        cacheService.delPrefix('fyp:');
        const allInvites = await db.all('SELECT collaborator_id FROM collab_invites WHERE draft_id = ?', draft.id);
        await createNotification(db, {
          userId: draft.user_id,
          actorId: req.user.id,
          type: 'COLLAB',
          title: 'Collab Post Published',
          body: `All collaborators accepted! Your collaboration post is now live.`,
          targetId: postId,
        });
        for (const inv of allInvites) {
          if (inv.collaborator_id === req.user.id) continue;
          await createNotification(db, {
            userId: inv.collaborator_id,
            actorId: draft.user_id,
            type: 'COLLAB',
            title: 'Collab Post Published',
            body: `Your collaboration post with @${req.user.username} is now live.`,
            targetId: postId,
          });
        }
        return res.json({ status: 'ACCEPTED', allAccepted: true, published: true, postId });
      }
    }

    await createNotification(db, {
      userId: draft.user_id,
      actorId: req.user.id,
      type: 'COLLAB',
      title: 'Collaboration Accepted',
      body: allAccepted
        ? `@${req.user.username} accepted! Your scheduled collab post will publish at its scheduled time.`
        : `@${req.user.username} accepted your collaboration invite.`,
      targetId: draft.id,
    });
    return res.json({ status: 'ACCEPTED', allAccepted, published: false });
  });

  // ---------------------------------------------------------------------------
  // 4. NOTIFICATIONS
  // ---------------------------------------------------------------------------
  app.get('/api/notifications', requireAuth, async (req, res) => {
    const allItems = await db.all(`
      SELECT
        n.*,
        a.display_alias as actor_alias, a.username as actor_username,
        a.avatar_url as actor_avatar, a.kyc_status as actor_kyc, a.org_verified as actor_org_verified
      FROM notifications n
      LEFT JOIN users a ON a.id = n.actor_id
      WHERE n.user_id = ?
      ORDER BY n.created_at DESC
      LIMIT 100
    `, req.user.id);

    // Safely enrich COLLAB notifications with invite & draft status
    const collabTargetIds = Array.from(
      new Set(allItems.filter((n) => n.type === 'COLLAB' && n.target_id).map((n) => n.target_id))
    );
    if (collabTargetIds.length > 0) {
      const phC = collabTargetIds.map(() => '?').join(',');
      const [invRows, draftRows] = await Promise.all([
        db
          .all(
            `SELECT draft_id, status FROM collab_invites WHERE collaborator_id = ? AND draft_id IN (${phC})`,
            req.user.id,
            ...collabTargetIds
          )
          .catch(() => []),
        db
          .all(
            `SELECT id, status, published_post_id, content, scheduled_for FROM post_drafts WHERE id IN (${phC})`,
            ...collabTargetIds
          )
          .catch(() => []),
      ]);
      const invMap = new Map(invRows.map((r) => [r.draft_id, r.status]));
      const draftMap = new Map(draftRows.map((r) => [r.id, r]));
      for (const n of allItems) {
        if (n.type === 'COLLAB' && n.target_id) {
          if (invMap.has(n.target_id)) n.collab_invite_status = invMap.get(n.target_id);
          const d = draftMap.get(n.target_id);
          if (d) {
            n.collab_draft_status = d.status;
            n.collab_published_post_id = d.published_post_id;
            n.collab_draft_content = d.content;
            n.collab_draft_scheduled_for = d.scheduled_for;
          }
        }
      }
    }

    const items = allItems.filter((i) => i.type !== 'MESSAGE').slice(0, 80);
    const messageAlerts = allItems.filter((i) => i.type === 'MESSAGE' && i.is_read === 0).slice(0, 15);
    const unreadCount = items.filter((i) => i.is_read === 0).length;

    const postIds = Array.from(
      new Set(
        items
          .filter((n) => n.target_id && ['LIKE', 'REPOST', 'COMMENT', 'REPLY', 'TAG', 'COLLAB', 'POST'].includes(n.type))
          .map((n) => n.target_id)
      )
    );
    const postSnippetMap = new Map();
    if (postIds.length > 0) {
      const ph = postIds.map(() => '?').join(',');
      const pRows = await db.all(`SELECT id, content FROM posts WHERE id IN (${ph})`, ...postIds).catch(() => []);
      for (const p of pRows) postSnippetMap.set(p.id, String(p.content || '').slice(0, 140));
    }

    const toActor = (n) => ({
      id: n.actor_id,
      display_alias: n.actor_alias || 'Boo Member',
      username: n.actor_username || '',
      avatar_url: n.actor_avatar || '',
      kyc_status: n.actor_kyc || '',
      org_verified: Boolean(n.actor_org_verified),
    });

    const grouped = [];
    const postBellItems = items.filter((n) => n.type === 'POST');
    if (postBellItems.length > 0) {
      const actors = [];
      const seenActors = new Set();
      for (const n of postBellItems) {
        if (n.actor_id && !seenActors.has(n.actor_id)) {
          seenActors.add(n.actor_id);
          actors.push(toActor(n));
        }
      }
      grouped.push({
        group_id: 'bell_posts',
        kind: 'POST_BELL_GROUP',
        type: 'POST',
        ids: postBellItems.map((n) => n.id),
        actors: actors.slice(0, 10),
        actor_count: actors.length,
        total_count: postBellItems.length,
        target_id: postBellItems[0].target_id,
        target_ids: postBellItems.map((n) => n.target_id).filter(Boolean),
        snippet: postBellItems[0].body || '',
        is_read: postBellItems.every((n) => n.is_read === 1) ? 1 : 0,
        created_at: postBellItems[0].created_at,
      });
    }

    const byTypeTarget = new Map();
    const standalone = [];
    for (const n of items) {
      if (n.type === 'POST') continue;
      if ((n.type === 'LIKE' || n.type === 'REPOST') && n.target_id) {
        const key = `${n.type}:${n.target_id}`;
        if (!byTypeTarget.has(key)) byTypeTarget.set(key, []);
        byTypeTarget.get(key).push(n);
      } else {
        standalone.push(n);
      }
    }

    const singleActorLikes = [];
    for (const [key, list] of byTypeTarget.entries()) {
      if (list[0].type === 'LIKE' && list.length === 1) {
        singleActorLikes.push(list[0]);
        continue;
      }
      const actors = [];
      const seen = new Set();
      for (const n of list) {
        if (n.actor_id && !seen.has(n.actor_id)) {
          seen.add(n.actor_id);
          actors.push(toActor(n));
        }
      }
      grouped.push({
        group_id: key,
        kind: 'TARGET_GROUP',
        type: list[0].type,
        ids: list.map((n) => n.id),
        actors: actors.slice(0, 10),
        actor_count: actors.length,
        total_count: list.length,
        target_id: list[0].target_id,
        target_ids: [list[0].target_id],
        snippet: postSnippetMap.get(list[0].target_id) || list[0].body || '',
        is_read: list.every((n) => n.is_read === 1) ? 1 : 0,
        created_at: list[0].created_at,
      });
    }

    const likesByActor = new Map();
    for (const n of singleActorLikes) {
      const k = n.actor_id || n.id;
      if (!likesByActor.has(k)) likesByActor.set(k, []);
      likesByActor.get(k).push(n);
    }
    for (const [actorKey, list] of likesByActor.entries()) {
      grouped.push({
        group_id: `like_actor:${actorKey}:${list[0].id}`,
        kind: list.length > 1 ? 'ACTOR_MULTI_LIKE' : 'SINGLE',
        type: 'LIKE',
        ids: list.map((n) => n.id),
        actors: [toActor(list[0])],
        actor_count: 1,
        total_count: list.length,
        target_id: list[0].target_id,
        target_ids: list.map((n) => n.target_id).filter(Boolean),
        title: list[0].title,
        snippet: postSnippetMap.get(list[0].target_id) || list[0].body || '',
        is_read: list.every((n) => n.is_read === 1) ? 1 : 0,
        created_at: list[0].created_at,
      });
    }

    for (const n of standalone) {
      grouped.push({
        group_id: n.id,
        kind: 'SINGLE',
        type: n.type,
        ids: [n.id],
        actors: n.actor_id ? [toActor(n)] : [],
        actor_count: n.actor_id ? 1 : 0,
        total_count: 1,
        target_id: n.target_id,
        target_ids: n.target_id ? [n.target_id] : [],
        title: n.title,
        snippet: n.body || postSnippetMap.get(n.target_id) || '',
        is_read: n.is_read,
        created_at: n.created_at,
        ...(n.collab_invite_status ? { collab_invite_status: n.collab_invite_status } : {}),
        ...(n.collab_draft_status ? { collab_draft_status: n.collab_draft_status } : {}),
        ...(n.collab_published_post_id ? { collab_published_post_id: n.collab_published_post_id } : {}),
        ...(n.collab_draft_content ? { collab_draft_content: n.collab_draft_content } : {}),
        ...(n.collab_draft_scheduled_for ? { collab_draft_scheduled_for: n.collab_draft_scheduled_for } : {}),
      });
    }

    grouped.sort((a, b) => String(b.created_at).localeCompare(String(a.created_at)));

    const unreadMsgRow = await db.get(
      `SELECT COUNT(*) as c FROM messages WHERE recipient_id = ? AND is_read = 0 AND (expires_at IS NULL OR expires_at > ?)`,
      req.user.id,
      new Date().toISOString()
    ).catch(() => ({ c: 0 }));
    const unreadMessagesCount = Number(unreadMsgRow?.c || 0);

    res.json({
      notifications: items.slice(0, 40),
      groupedNotifications: grouped.slice(0, 50),
      messageAlerts,
      unreadCount,
      unreadMessagesCount,
    });
  });

  app.post('/api/notifications/read-all', requireAuth, async (req, res) => {
    await db.run('UPDATE notifications SET is_read = 1 WHERE user_id = ?', req.user.id);
    res.json({ ok: true });
  });

  app.post('/api/notifications/:id/read', requireAuth, async (req, res) => {
    await db.run(
      'UPDATE notifications SET is_read = 1 WHERE id = ? AND user_id = ?',
      req.params.id,
      req.user.id
    );
    res.json({ ok: true });
  });

  app.post('/api/notifications/read-batch', requireAuth, async (req, res) => {
    const ids = Array.isArray(req.body?.ids) ? req.body.ids.filter((x) => typeof x === 'string' && x).slice(0, 100) : [];
    if (ids.length > 0) {
      const ph = ids.map(() => '?').join(',');
      await db.run(`UPDATE notifications SET is_read = 1 WHERE user_id = ? AND id IN (${ph})`, req.user.id, ...ids);
    }
    res.json({ ok: true });
  });

  function dmThreadKey(u1, u2) {
    return u1 < u2 ? `${u1}:${u2}` : `${u2}:${u1}`;
  }

  // ---------------------------------------------------------------------------
  // 5. DIRECT MESSAGES
  // ---------------------------------------------------------------------------
  async function getAffiliatedOrg(userId) {
    const row = await db.get(`
      SELECT o.id, o.display_alias, o.org_name, o.username, o.avatar_url, oa.role_label
      FROM organization_affiliations oa
      JOIN users o ON o.id = oa.org_user_id AND o.org_verified = 1
      JOIN users au ON au.id = oa.affiliate_user_id AND (au.kyc_status = 'VERIFIED' OR au.org_verified = 1)
      WHERE oa.affiliate_user_id = ?
      ORDER BY oa.created_at DESC
      LIMIT 1
    `, userId);
    if (!row) return null;
    return {
      id: row.id,
      display_alias: row.org_name || row.display_alias,
      username: row.username,
      avatar_url: row.avatar_url || '',
      role_label: row.role_label || '',
    };
  }

  app.get('/api/messages/threads', requireAuth, async (req, res) => {
    const nowIsoThreads = new Date().toISOString();
    const rows = await db.all(`
      SELECT
        m.*,
        CASE WHEN m.sender_id = ? THEN m.recipient_id ELSE m.sender_id END as peer_id
      FROM messages m
      WHERE (m.sender_id = ? OR m.recipient_id = ?)
        AND (m.expires_at IS NULL OR m.expires_at > ?)
      ORDER BY m.created_at DESC
    `, req.user.id, req.user.id, req.user.id, nowIsoThreads);

    const threadMap = new Map();
    for (const r of rows) {
      let hiddenIds = [];
      try {
        hiddenIds = JSON.parse(r.hidden_for_users || '[]');
      } catch {
        hiddenIds = [];
      }
      if (Array.isArray(hiddenIds) && hiddenIds.includes(req.user.id)) continue;
      if (!threadMap.has(r.peer_id)) {
        const peer = await db.get(`
          SELECT id, display_alias, username, avatar_url, kyc_status, org_verified, precise_location
          FROM users WHERE id = ?
        `, r.peer_id);
        if (!peer) continue;
        peer.affiliated_org = await getAffiliatedOrg(peer.id);
        const unreadRow = await db.get(`
          SELECT COUNT(*) as c FROM messages WHERE sender_id = ? AND recipient_id = ? AND is_read = 0
        `, r.peer_id, req.user.id);
        const unread = Number(unreadRow?.c || 0);
        const plainBody = r.deleted_for_everyone ? '' : safeDecryptDm(r.body);
        const previewText = r.deleted_for_everyone
          ? 'This message was deleted'
          : r.media_type === 'payment'
            ? `₦ Payment: ${plainBody || 'Sent payment'}`
            : r.media_type === 'shared_post'
              ? `Shared a post${plainBody ? `: ${plainBody}` : ''}`
              : plainBody ||
                (r.media_type === 'voice'
                  ? '🎤 Voice note'
                  : r.media_type === 'image'
                    ? '📷 Photo'
                    : r.media_type === 'video'
                      ? '🎬 Video'
                      : '');
        threadMap.set(r.peer_id, {
          peer,
          lastMessage: previewText,
          lastAt: r.created_at,
          unreadCount: unread,
          peer_typing: isPeerDmTyping(req.user.id, r.peer_id),
        });
      }
    }

    const nowIso = new Date().toISOString();
    const mutualRows = await db.all(`
      SELECT DISTINCT u.id, u.display_alias, u.username, u.avatar_url, u.kyc_status, u.org_verified, u.city, u.precise_location
      FROM users u
      WHERE u.id != ?
        AND (
          (
            EXISTS (
              SELECT 1 FROM subscriptions s1
              WHERE s1.subscriber_id = ? AND s1.target_user_id = u.id
                AND (s1.expires_at IS NULL OR s1.expires_at > ?)
            )
            AND EXISTS (
              SELECT 1 FROM subscriptions s2
              WHERE s2.subscriber_id = u.id AND s2.target_user_id = ?
                AND (s2.expires_at IS NULL OR s2.expires_at > ?)
            )
          )
          OR (
            EXISTS (
              SELECT 1 FROM follows f1
              WHERE f1.follower_id = ? AND f1.target_user_id = u.id
            )
            AND EXISTS (
              SELECT 1 FROM follows f2
              WHERE f2.follower_id = u.id AND f2.target_user_id = ?
            )
          )
        )
        AND NOT EXISTS (
          SELECT 1 FROM user_blocks b
          WHERE (b.blocker_id = ? AND b.blocked_id = u.id)
             OR (b.blocker_id = u.id AND b.blocked_id = ?)
        )
      ORDER BY u.display_alias ASC
      LIMIT 40
    `, req.user.id, req.user.id, nowIso, req.user.id, nowIso, req.user.id, req.user.id, req.user.id, req.user.id);

    const mutualSuggestions = await Promise.all(
      mutualRows
        .filter((u) => !threadMap.has(u.id))
        .map(async (u) => ({ ...u, affiliated_org: await getAffiliatedOrg(u.id) }))
    );

    res.json({ threads: Array.from(threadMap.values()), mutualSuggestions });
  });

  app.get('/api/messages/:peerId', requireAuth, async (req, res) => {
    const peer = await db.get(`
      SELECT id, role, display_alias, username, avatar_url, kyc_status, org_verified, precise_location, bio, last_active_at, created_at
      FROM users WHERE id = ?
    `, req.params.peerId);
    if (!peer) return res.status(404).json({ error: 'Member not found.' });
    peer.affiliated_org = await getAffiliatedOrg(peer.id);

    await db.run('UPDATE messages SET is_read = 1 WHERE sender_id = ? AND recipient_id = ?', peer.id, req.user.id);

    const nowIsoMsg = new Date().toISOString();
    const rawMessagesAll = await db.all(`
      SELECT * FROM messages
      WHERE ((sender_id = ? AND recipient_id = ?) OR (sender_id = ? AND recipient_id = ?))
        AND (expires_at IS NULL OR expires_at > ?)
      ORDER BY created_at ASC
      LIMIT 100
    `, req.user.id, peer.id, peer.id, req.user.id, nowIsoMsg);

    const rawMessages = rawMessagesAll.filter((m) => {
      try {
        const hidden = JSON.parse(m.hidden_for_users || '[]');
        return !Array.isArray(hidden) || !hidden.includes(req.user.id);
      } catch {
        return true;
      }
    });

    const msgById = new Map(rawMessages.map((m) => [m.id, m]));
    const dmReactionsMap = await loadMessageReactionsMap(
      db,
      'dm',
      rawMessages.map((m) => m.id),
      req.user.id
    );
    const getEscrowByMsg = { get: (...a) => db.get('SELECT * FROM escrow_payments WHERE message_id = ?', ...a), all: (...a) => db.all('SELECT * FROM escrow_payments WHERE message_id = ?', ...a), run: (...a) => db.run('SELECT * FROM escrow_payments WHERE message_id = ?', ...a) };
    const messages = await Promise.all(rawMessages.map(async (m) => {
      const decryptedBody = m.deleted_for_everyone ? '' : safeDecryptDm(m.body);
      let enriched = {
        ...m,
        body: decryptedBody,
        is_pinned: Boolean(m.is_pinned),
        deleted_for_everyone: Boolean(m.deleted_for_everyone),
        reactions: dmReactionsMap.get(m.id) || [],
      };
      if (m.media_type === 'payment') {
        const escrow = await getEscrowByMsg.get(m.id) || null;
        enriched = { ...enriched, escrow };
      } else if (m.media_type === 'shared_post' && m.media_data) {
        try {
          const snap = JSON.parse(m.media_data);
          if (snap && snap.authorUsername) {
            const authorRow = await db.get(
              'SELECT id, kyc_status, org_verified FROM users WHERE LOWER(username) = LOWER(?)',
              snap.authorUsername
            );
            if (authorRow) {
              snap.authorKyc = authorRow.kyc_status;
              snap.authorOrgVerified = Boolean(authorRow.org_verified);
              snap.authorAffiliatedOrg = await getAffiliatedOrg(authorRow.id);
              enriched = { ...enriched, media_data: JSON.stringify(snap) };
            }
          }
        } catch {
          // Ignore malformed snapshot
        }
      }
      if (m.reply_to_id) {
        const target =
          msgById.get(m.reply_to_id) ||
          (await db.get('SELECT id, sender_id, body, media_type, deleted_for_everyone FROM messages WHERE id = ?', m.reply_to_id));
        if (target) {
          enriched = {
            ...enriched,
            reply_to: {
              id: target.id,
              sender_id: target.sender_id,
              body: target.deleted_for_everyone ? '' : safeDecryptDm(target.body || ''),
              media_type: target.media_type || 'text',
            },
          };
        }
      }
      return enriched;
    }));

    const tKey = dmThreadKey(req.user.id, peer.id);
    const threadSettings = (await db.get('SELECT disappearing_seconds, block_screenshots FROM dm_thread_settings WHERE thread_key = ?', tKey).catch(() => null)) || {
      disappearing_seconds: 0,
      block_screenshots: 0,
    };
    const pinnedMessages = messages
      .filter((m) => m.is_pinned)
      .sort((a, b) => String(b.pinned_at || b.created_at).localeCompare(String(a.pinned_at || a.created_at)))
      .slice(0, 5);

    const isBlockedByMe = Boolean(
      await db.get('SELECT 1 FROM user_blocks WHERE blocker_id = ? AND blocked_id = ?', req.user.id, peer.id)
    );
    const hasBlockedMe = Boolean(
      await db.get('SELECT 1 FROM user_blocks WHERE blocker_id = ? AND blocked_id = ?', peer.id, req.user.id)
    );

    res.json({
      peer,
      messages,
      pinnedMessages,
      threadSettings: {
        disappearing_seconds: Number(threadSettings.disappearing_seconds || 0),
        block_screenshots: Boolean(threadSettings.block_screenshots),
      },
      isBlockedByMe,
      hasBlockedMe,
      peerTyping: isPeerDmTyping(req.user.id, peer.id),
    });
  });

  app.post('/api/messages/typing', requireAuth, async (req, res) => {
    const peerId = String(req.body?.peerId || '').trim();
    if (!peerId) return res.status(400).json({ error: 'peerId is required.' });
    setDmTyping(req.user.id, peerId, Boolean(req.body?.typing));
    res.json({ ok: true });
  });

  app.get('/api/messages/:id/reactions', requireAuth, async (req, res) => {
    const msg = await db.get('SELECT id, sender_id, recipient_id FROM messages WHERE id = ?', req.params.id);
    if (!msg) return res.status(404).json({ error: 'Message not found.' });
    if (msg.sender_id !== req.user.id && msg.recipient_id !== req.user.id) {
      return res.status(403).json({ error: 'Not a participant in this conversation.' });
    }
    const reactors = await loadMessageReactionDetails(db, 'dm', msg.id, req.user.id);
    res.json({ reactors });
  });

  app.post('/api/messages/:id/reactions', requireAuth, async (req, res) => {
    const msg = await db.get('SELECT id, sender_id, recipient_id FROM messages WHERE id = ?', req.params.id);
    if (!msg) return res.status(404).json({ error: 'Message not found.' });
    if (msg.sender_id !== req.user.id && msg.recipient_id !== req.user.id) {
      return res.status(403).json({ error: 'Not a participant in this conversation.' });
    }
    const result = await toggleMessageReaction(db, {
      messageType: 'dm',
      messageId: msg.id,
      userId: req.user.id,
      emoji: req.body?.emoji,
    });
    res.json({ ok: true, ...result });
  });

  app.put('/api/messages/thread/:peerId/settings', requireAuth, async (req, res) => {
    const tKey = dmThreadKey(req.user.id, req.params.peerId);
    const existing = await db.get('SELECT * FROM dm_thread_settings WHERE thread_key = ?', tKey).catch(() => null);
    const nextTtl =
      typeof req.body?.disappearingSeconds === 'number'
        ? Math.max(0, Math.min(2592000, Math.round(req.body.disappearingSeconds)))
        : Number(existing?.disappearing_seconds || 0);
    const nextBlockSs =
      typeof req.body?.blockScreenshots === 'boolean'
        ? (req.body.blockScreenshots ? 1 : 0)
        : Number(existing?.block_screenshots || 0);
    const now = new Date().toISOString();
    await db.run(
      `INSERT INTO dm_thread_settings (thread_key, disappearing_seconds, block_screenshots, updated_at)
       VALUES (?, ?, ?, ?)
       ON CONFLICT (thread_key) DO UPDATE SET disappearing_seconds = excluded.disappearing_seconds, block_screenshots = excluded.block_screenshots, updated_at = excluded.updated_at`,
      tKey,
      nextTtl,
      nextBlockSs,
      now
    );
    res.json({ disappearing_seconds: nextTtl, block_screenshots: Boolean(nextBlockSs) });
  });

  app.post('/api/messages/:id/pin', requireAuth, async (req, res) => {
    const msg = await db.get('SELECT * FROM messages WHERE id = ?', req.params.id);
    if (!msg || (msg.sender_id !== req.user.id && msg.recipient_id !== req.user.id)) {
      return res.status(404).json({ error: 'Message not found.' });
    }
    if (msg.is_pinned) return res.json({ pinned: true });
    const countRow = await db.get(
      `SELECT COUNT(*) as c FROM messages
       WHERE is_pinned = 1
         AND ((sender_id = ? AND recipient_id = ?) OR (sender_id = ? AND recipient_id = ?))`,
      msg.sender_id,
      msg.recipient_id,
      msg.recipient_id,
      msg.sender_id
    );
    if (Number(countRow?.c || 0) >= 5) {
      return res.status(400).json({ error: 'Maximum of 5 pinned messages reached in this chat. Unpin one first.' });
    }
    await db.run(
      'UPDATE messages SET is_pinned = 1, pinned_at = ?, pinned_by = ? WHERE id = ?',
      new Date().toISOString(),
      req.user.id,
      msg.id
    );
    res.json({ pinned: true });
  });

  app.delete('/api/messages/:id/pin', requireAuth, async (req, res) => {
    const msg = await db.get('SELECT * FROM messages WHERE id = ?', req.params.id);
    if (!msg || (msg.sender_id !== req.user.id && msg.recipient_id !== req.user.id)) {
      return res.status(404).json({ error: 'Message not found.' });
    }
    await db.run('UPDATE messages SET is_pinned = 0, pinned_at = NULL, pinned_by = NULL WHERE id = ?', msg.id);
    res.json({ pinned: false });
  });

  app.post('/api/messages/:peerId', requireAuth, async (req, res) => {
    const body = String(req.body?.body || '').trim();
    const mediaType = ['text', 'image', 'video', 'voice'].includes(req.body?.mediaType) ? req.body.mediaType : 'text';
    let mediaData = typeof req.body?.mediaData === 'string' ? req.body.mediaData : '';
    const durationSec = typeof req.body?.durationSec === 'number' ? Math.max(1, Math.round(req.body.durationSec)) : null;
    const rawReplyToId = typeof req.body?.replyToId === 'string' ? req.body.replyToId.trim() : '';

    if (!body && !mediaData) {
      return res.status(400).json({ error: 'Message text or media attachment is required.' });
    }
    if (body.length > 1000) {
      return res.status(400).json({ error: 'Message text cannot exceed 1000 characters.' });
    }
    const isRemoteMedia = mediaData.startsWith('https://') || mediaData.startsWith('http://');
    if (mediaData && !mediaData.startsWith('data:') && !(mediaType === 'image' && isRemoteMedia)) {
      return res.status(400).json({ error: 'Invalid media payload.' });
    }
    if (isRemoteMedia) {
      const urlCheck = validateSafeBrowserUrl(mediaData);
      if (!urlCheck.ok) {
        return res.status(400).json({ error: 'Invalid remote media URL.' });
      }
      mediaData = urlCheck.normalized;
    }
    if (mediaData && mediaData.startsWith('data:')) {
      const clientAudit = req.body?.mediaAudit || null;
      const verdict =
        mediaType === 'image'
          ? await inspectImagePayloadStrong(mediaData, { context: 'dm', requireFace: false, clientAudit })
          : mediaType === 'video'
            ? await inspectVideoPayloadStrong(mediaData, { clientAudit })
            : mediaType === 'voice'
              ? inspectAudioPayload(mediaData, { clientAudit })
              : { ok: true };
      if (!verdict.ok) {
        return res.status(422).json({ error: verdict.error, code: verdict.code });
      }
    }

    const peer = await db.get('SELECT id, username, message_privacy FROM users WHERE id = ?', req.params.peerId);
    if (!peer || peer.id === req.user.id) {
      return res.status(404).json({ error: 'Recipient not found.' });
    }
    const blocked = await { get: (...a) => db.get('SELECT 1 FROM user_blocks WHERE (blocker_id = ? AND blocked_id = ?) OR (blocker_id = ? AND blocked_id = ?)', ...a), all: (...a) => db.all('SELECT 1 FROM user_blocks WHERE (blocker_id = ? AND blocked_id = ?) OR (blocker_id = ? AND blocked_id = ?)', ...a), run: (...a) => db.run('SELECT 1 FROM user_blocks WHERE (blocker_id = ? AND blocked_id = ?) OR (blocker_id = ? AND blocked_id = ?)', ...a) }.get(req.user.id, peer.id, peer.id, req.user.id);
    if (blocked) {
      return res.status(403).json({ error: 'You cannot send messages in a blocked conversation.' });
    }

    const privacy = peer.message_privacy || 'everyone';
    if (privacy === 'verified' && req.user.kyc_status !== 'VERIFIED' && !req.user.org_verified) {
      return res.status(403).json({
        error: `@${peer.username} only accepts messages from verified accounts.`,
      });
    }
    if (privacy === 'following') {
      const peerFollowsMe = await db.get(
        'SELECT 1 FROM follows WHERE follower_id = ? AND target_user_id = ?',
        peer.id,
        req.user.id
      );
      const peerSubsMe = await db.get(
        'SELECT 1 FROM subscriptions WHERE subscriber_id = ? AND target_user_id = ?',
        peer.id,
        req.user.id
      );
      const existingThread = await db.get(
        'SELECT 1 FROM messages WHERE sender_id = ? AND recipient_id = ? LIMIT 1',
        peer.id,
        req.user.id
      );
      if (!peerFollowsMe && !peerSubsMe && !existingThread) {
        return res.status(403).json({
          error: `@${peer.username} only accepts messages from people they follow.`,
        });
      }
    }

    let validReplyToId = null;
    if (rawReplyToId) {
      const targetMsg = await db.get(`
        SELECT id FROM messages
        WHERE id = ? AND ((sender_id = ? AND recipient_id = ?) OR (sender_id = ? AND recipient_id = ?))
      `, rawReplyToId, req.user.id, peer.id, peer.id, req.user.id);
      if (targetMsg) validReplyToId = targetMsg.id;
    }

    const id = generateId();
    const now = new Date().toISOString();
    const tKey = dmThreadKey(req.user.id, peer.id);
    const tSet = await db.get('SELECT disappearing_seconds FROM dm_thread_settings WHERE thread_key = ?', tKey).catch(() => null);
    const ttl = Number(tSet?.disappearing_seconds || 0);
    const expiresAt = ttl > 0 ? new Date(Date.now() + ttl * 1000).toISOString() : null;
    const encryptedBody = body ? encryptMessage(body) : '';

    await db.run(`
      INSERT INTO messages (id, sender_id, recipient_id, body, media_type, media_data, duration_sec, reply_to_id, edited_at, is_read, expires_at, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, 0, ?, ?)
    `, id, req.user.id, peer.id, encryptedBody, mediaType, mediaData, durationSec, validReplyToId, expiresAt, now);

    setDmTyping(req.user.id, peer.id, false);

    const notifPreview =
      body ||
      (mediaType === 'voice' ? 'Sent a voice note' : mediaType === 'image' ? 'Sent a photo' : 'Sent a video');

    await createNotification(db, {
      userId: peer.id,
      actorId: req.user.id,
      type: 'MESSAGE',
      title: 'New Message',
      body: `${req.user.display_alias} (@${req.user.username}): ${notifPreview.slice(0, 70)}`,
      targetId: req.user.id,
    });

    const message = await db.get('SELECT * FROM messages WHERE id = ?', id);
    res.status(201).json({
      message: message ? { ...message, body: body } : message,
    });
  });

  app.patch('/api/messages/:messageId', requireAuth, async (req, res) => {
    const msg = await db.get('SELECT * FROM messages WHERE id = ?', req.params.messageId);
    if (!msg) return res.status(404).json({ error: 'Message not found.' });
    if (msg.sender_id !== req.user.id) {
      return res.status(403).json({ error: 'You can only edit your own messages.' });
    }
    const elapsedMs = Date.now() - new Date(msg.created_at).getTime();
    if (elapsedMs > 15 * 60 * 1000) {
      return res.status(403).json({
        error: 'Messages can only be edited within 15 minutes of sending.',
        code: 'EDIT_WINDOW_EXPIRED',
      });
    }
    const body = String(req.body?.body || '').trim();
    if (!body || body.length > 1000) {
      return res.status(400).json({ error: 'Edited message must be 1–1000 characters.' });
    }
    const now = new Date().toISOString();
    await db.run('UPDATE messages SET body = ?, edited_at = ? WHERE id = ?', encryptMessage(body), now, msg.id);
    const updated = await db.get('SELECT * FROM messages WHERE id = ?', msg.id);
    res.json({ message: updated ? { ...updated, body } : updated });
  });

  app.delete('/api/messages/:messageId', requireAuth, async (req, res) => {
    const msg = await db.get('SELECT * FROM messages WHERE id = ?', req.params.messageId);
    if (!msg) return res.status(404).json({ error: 'Message not found.' });
    if (msg.sender_id !== req.user.id && msg.recipient_id !== req.user.id) {
      return res.status(403).json({ error: 'Not authorized to delete this message.' });
    }
    const scope = String(req.query?.scope || req.body?.scope || 'me');
    if (scope === 'everyone') {
      if (msg.sender_id !== req.user.id) {
        return res.status(403).json({ error: 'Only the sender can delete for everyone.' });
      }
      if (msg.deleted_for_everyone) {
        return res.status(400).json({ error: 'This message was already deleted for everyone. You can only delete it for yourself.' });
      }
      await db.run(
        "UPDATE messages SET deleted_for_everyone = 1, body = '', media_data = '', media_type = 'text', is_pinned = 0, pinned_at = NULL, pinned_by = NULL WHERE id = ?",
        msg.id
      );
      await db.run("DELETE FROM message_reactions WHERE message_type = 'dm' AND message_id = ?", msg.id).catch(() => {});
      return res.json({ deleted: true, scope: 'everyone', id: msg.id });
    }
    let hidden = [];
    try {
      hidden = JSON.parse(msg.hidden_for_users || '[]');
      if (!Array.isArray(hidden)) hidden = [];
    } catch {
      hidden = [];
    }
    if (!hidden.includes(req.user.id)) hidden.push(req.user.id);
    await db.run('UPDATE messages SET hidden_for_users = ? WHERE id = ?', JSON.stringify(hidden), msg.id);
    res.json({ deleted: true, scope: 'me', id: msg.id });
  });

  // ---------------------------------------------------------------------------
  // 6. WALLET (NGN Available Balance, Pending Escrow, Deposit & Withdrawal)
  // ---------------------------------------------------------------------------
  async function ensureWallet(userId, txDb = db) {
    let w = await txDb.get('SELECT * FROM wallets WHERE user_id = ?', userId);
    if (!w) {
      const now = new Date().toISOString();
      await txDb.run(`
        INSERT INTO wallets (user_id, available_balance_ngn, pending_balance_ngn, bank_name, account_last4, account_name, updated_at)
        VALUES (?, 0, 0, '', '', '', ?)
        ON CONFLICT (user_id) DO NOTHING
      `, userId, now);
      w = await txDb.get('SELECT * FROM wallets WHERE user_id = ?', userId);
    }
    return w;
  }

  app.get('/api/wallet', requireAuth, async (req, res) => {
    const wallet = await ensureWallet(req.user.id);
    const transactions = await db.all(`
      SELECT * FROM wallet_transactions WHERE user_id = ? ORDER BY created_at DESC LIMIT 30
    `, req.user.id);
    res.json({ wallet, transactions });
  });

  const isProdWalletEnv =
    process.env.NODE_ENV === 'production' ||
    Boolean(process.env.VERCEL && process.env.VERCEL_ENV !== 'development');
  const allowSandboxWallet = !isProdWalletEnv || process.env.ALLOW_SANDBOX_WALLET === 'true';

  async function readWalletIdempotency(req, endpoint, txDb = db) {
    const rawKey = String(req.headers['idempotency-key'] || '').trim();
    if (!rawKey || rawKey.length > 128) return null;
    const scopedKey = `${req.user.id}:${endpoint}:${rawKey}`;
    try {
      const existing = await txDb.get(
        'SELECT status_code, response_json FROM wallet_idempotency_keys WHERE idempotency_key = ?',
        scopedKey
      );
      if (existing) {
        return { scopedKey, hit: true, statusCode: existing.status_code, payload: JSON.parse(existing.response_json) };
      }
    } catch {
      // ignore
    }
    return { scopedKey, hit: false };
  }

  async function storeWalletIdempotency(scopedKey, userId, endpoint, statusCode, payload, txDb = db) {
    if (!scopedKey) return;
    try {
      await txDb.run(
        `INSERT INTO wallet_idempotency_keys (idempotency_key, user_id, endpoint, status_code, response_json, created_at)
         VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING`,
        scopedKey,
        userId,
        endpoint,
        statusCode,
        JSON.stringify(payload),
        new Date().toISOString()
      );
    } catch {
      // non-fatal
    }
  }

  const depositSchema = z.object({
    amountNgn: z.number().int().min(1000, 'Minimum deposit is ₦1,000').max(10000000),
    channel: z.enum(['Bank Transfer (NIP)', 'Virtual Account', 'USSD (*737# / *901#)', 'Paystack Transfer']).default('Bank Transfer (NIP)'),
  });

  app.post('/api/wallet/deposit', requireAuth, async (req, res) => {
    if (!allowSandboxWallet) {
      await logSecurityEvent(db, {
        eventType: 'WALLET_SANDBOX_DEPOSIT_BLOCKED',
        severity: 'high',
        userId: req.user.id,
        req,
        detail: { endpoint: '/api/wallet/deposit' },
      });
      return res.status(403).json({
        error: 'Direct wallet self-deposit is disabled in production. Complete payment via verified provider checkout.',
      });
    }

    const parsed = depositSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid deposit amount' });
    }
    const { amountNgn, channel } = parsed.data;
    const now = new Date().toISOString();
    const ref = `BOO-DEP-${Math.floor(100000 + Math.random() * 900000)}`;

    const result = await db.transaction(async (tx) => {
      const idemp = await readWalletIdempotency(req, 'deposit', tx);
      if (idemp?.hit) return { statusCode: idemp.statusCode, payload: idemp.payload };

      const wallet = await ensureWallet(req.user.id, tx);
      await tx.run(`
        UPDATE wallets SET available_balance_ngn = available_balance_ngn + ?, updated_at = ? WHERE user_id = ?
      `, amountNgn, now, req.user.id);

      await tx.run(`
        INSERT INTO wallet_transactions (id, user_id, type, amount_ngn, status, reference, description, channel, created_at)
        VALUES (?, ?, 'DEPOSIT', ?, 'COMPLETED', ?, ?, ?, ?)
      `, generateId(), req.user.id, amountNgn, ref, `Wallet deposit via ${channel}`, channel, now);

      const updated = await tx.get('SELECT * FROM wallets WHERE user_id = ?', req.user.id);
      const payload = { wallet: updated, reference: ref, previousBalance: wallet.available_balance_ngn };
      await storeWalletIdempotency(idemp?.scopedKey, req.user.id, 'deposit', 201, payload, tx);
      return { statusCode: 201, payload };
    });

    res.status(result.statusCode).json(result.payload);
  });

  const withdrawSchema = z.object({
    amountNgn: z.number().int().min(1000, 'Minimum withdrawal is ₦1,000').max(10000000),
    bankName: z.string().min(2).max(60),
    accountNumber: z.string().regex(/^\d{10}$/, 'Enter a valid 10-digit Nigerian NUBAN account number'),
    accountName: z.string().min(2).max(80),
  });

  app.post('/api/wallet/withdraw', requireAuth, sensitiveLimiter, async (req, res) => {
    const parsed = withdrawSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid withdrawal details' });
    }
    const { amountNgn, bankName, accountNumber, accountName } = parsed.data;
    const now = new Date().toISOString();
    const last4 = accountNumber.slice(-4);
    const ref = `BOO-WDR-${Math.floor(100000 + Math.random() * 900000)}`;

    const result = await db.transaction(async (tx) => {
      const idemp = await readWalletIdempotency(req, 'withdraw', tx);
      if (idemp?.hit) return { statusCode: idemp.statusCode, payload: idemp.payload };

      await ensureWallet(req.user.id, tx);

      // Atomic conditional balance debit prevents TOCTOU double-spend races
      const debit = await tx.run(`
        UPDATE wallets
        SET available_balance_ngn = available_balance_ngn - ?,
            bank_name = ?, account_last4 = ?, account_name = ?, updated_at = ?
        WHERE user_id = ? AND available_balance_ngn >= ?
      `, amountNgn, bankName.trim(), last4, accountName.trim(), now, req.user.id, amountNgn);

      if (!debit?.changes) {
        return { statusCode: 400, payload: { error: 'Insufficient available balance for this withdrawal.' } };
      }

      await tx.run(`
        INSERT INTO wallet_transactions (id, user_id, type, amount_ngn, status, reference, description, channel, created_at)
        VALUES (?, ?, 'WITHDRAWAL', ?, 'COMPLETED', ?, ?, 'NIP Bank Transfer', ?)
      `, generateId(), req.user.id, amountNgn, ref, `Payout to ${bankName.trim()} •••• ${last4} (${accountName.trim()})`, now);

      const updated = await tx.get('SELECT * FROM wallets WHERE user_id = ?', req.user.id);
      const payload = { wallet: updated, reference: ref };
      await storeWalletIdempotency(idemp?.scopedKey, req.user.id, 'withdraw', 201, payload, tx);
      return { statusCode: 201, payload };
    });

    res.status(result.statusCode).json(result.payload);
  });

  app.post('/api/wallet/release-pending', requireAuth, async (req, res) => {
    if (!allowSandboxWallet) {
      await logSecurityEvent(db, {
        eventType: 'WALLET_SELF_RELEASE_BLOCKED',
        severity: 'high',
        userId: req.user.id,
        req,
        detail: { endpoint: '/api/wallet/release-pending' },
      });
      return res.status(403).json({
        error: 'Pending escrow can only be released through payer confirmation or admin dispute resolution.',
      });
    }
    const now = new Date().toISOString();
    const ref = `BOO-REL-${Math.floor(100000 + Math.random() * 900000)}`;

    const result = await db.transaction(async (tx) => {
      const wallet = await ensureWallet(req.user.id, tx);
      if (wallet.pending_balance_ngn <= 0) {
        return { statusCode: 400, payload: { error: 'No pending escrow balance to release.' } };
      }
      const amount = wallet.pending_balance_ngn;

      const release = await tx.run(`
        UPDATE wallets
        SET available_balance_ngn = available_balance_ngn + pending_balance_ngn, pending_balance_ngn = 0, updated_at = ?
        WHERE user_id = ? AND pending_balance_ngn > 0
      `, now, req.user.id);
      if (!release?.changes) {
        return { statusCode: 400, payload: { error: 'No pending escrow balance to release.' } };
      }

      await tx.run(`
        UPDATE wallet_transactions SET status = 'COMPLETED' WHERE user_id = ? AND type = 'ESCROW_HOLD' AND status = 'PENDING'
      `, req.user.id);

      await tx.run(`
        INSERT INTO wallet_transactions (id, user_id, type, amount_ngn, status, reference, description, channel, created_at)
        VALUES (?, ?, 'ESCROW_RELEASE', ?, 'COMPLETED', ?, 'Pending booking escrow released to available balance', 'Safety Escrow', ?)
      `, generateId(), req.user.id, amount, ref, now);

      const updated = await tx.get('SELECT * FROM wallets WHERE user_id = ?', req.user.id);
      return { statusCode: 200, payload: { wallet: updated, released: amount } };
    });

    res.status(result.statusCode).json(result.payload);
  });

  // ---------------------------------------------------------------------------
  // 7. SETTINGS & APP-DETECTED NIGERIA LOCATION (Non-Editable by User)
  // ---------------------------------------------------------------------------
  async function reverseGeocodeRealLocation(lat, lng) {
    // 1. Primary: BigDataCloud Reverse Geocode (fast, reliable on serverless, no API key)
    try {
      const c1 = new AbortController();
      const t1 = setTimeout(() => c1.abort(), 3500);
      const bdcUrl = `https://api.bigdatacloud.net/data/reverse-geocode-client?latitude=${encodeURIComponent(lat)}&longitude=${encodeURIComponent(lng)}&localityLanguage=en`;
      const r1 = await fetch(bdcUrl, { signal: c1.signal });
      clearTimeout(t1);
      if (r1.ok) {
        const d = await r1.json();
        const locality = d.locality || '';
        const city = d.city || d.principalSubdivision || '';
        const state = d.principalSubdivision || '';
        const country = d.countryName || '';
        const parts = [locality, city, state, country].filter((v, i, arr) => v && arr.indexOf(v) === i);
        if (parts.length > 0) {
          return {
            name: parts.slice(0, 3).join(', '),
            city: city || state || country || 'Detected',
            lat,
            lng,
            source: 'GPS_REAL',
          };
        }
      }
    } catch {
      // Fall through to Nominatim
    }

    // 2. Secondary: OpenStreetMap Nominatim
    try {
      const c2 = new AbortController();
      const t2 = setTimeout(() => c2.abort(), 3500);
      const nomUrl = `https://nominatim.openstreetmap.org/reverse?format=jsonv2&lat=${encodeURIComponent(lat)}&lon=${encodeURIComponent(lng)}&zoom=16&addressdetails=1`;
      const r2 = await fetch(nomUrl, {
        headers: { 'User-Agent': 'Boo-App/1.0' },
        signal: c2.signal,
      });
      clearTimeout(t2);
      if (r2.ok) {
        const data = await r2.json();
        const a = data?.address || {};
        const area = a.suburb || a.neighbourhood || a.city_district || a.town || a.village || '';
        const city = a.city || a.county || a.state_district || a.state || '';
        const state = a.state || '';
        const parts = [area, city, state].filter((v, i, arr) => v && arr.indexOf(v) === i);
        if (parts.length > 0) {
          return {
            name: parts.slice(0, 3).join(', '),
            city: city || state || 'Detected',
            lat,
            lng,
            source: 'GPS_REAL',
          };
        }
      }
    } catch {
      // Offline fallback: return exact GPS coordinates instead of faking a city
    }

    return {
      name: `${lat.toFixed(4)}, ${lng.toFixed(4)}`,
      city: `${lat.toFixed(2)}, ${lng.toFixed(2)}`,
      lat,
      lng,
      source: 'GPS_COORDS',
    };
  }

  app.post('/api/location/detect', requireAuth, async (req, res) => {
    const { lat, lng } = req.body || {};
    if (typeof lat !== 'number' || typeof lng !== 'number' || lat < -90 || lat > 90 || lng < -180 || lng > 180) {
      return res.status(400).json({ error: 'Valid GPS coordinates are required to detect your location.' });
    }
    const matched = await reverseGeocodeRealLocation(lat, lng);
    await db.run('UPDATE users SET city = ?, precise_location = ? WHERE id = ?', 
      matched.city,
      matched.name,
      req.user.id
    );
    const updated = await db.get(`
      SELECT id, email, phone, role, display_alias, username, username_change_count,
             city, precise_location, bio, avatar_url, banner_url, show_location_on_posts,
             show_subscriptions_public, show_subscribers_public, show_subscribing_public, dob, kyc_status, created_at
      FROM users WHERE id = ?
    `, req.user.id);
    if (updated && (!updated.phone || updated.phone.startsWith('unset:'))) updated.phone = '';
    res.json({ user: updated, detected: matched });
  });

  app.patch('/api/settings', requireAuth, async (req, res) => {
    const {
      accountType,
      showLocationOnPosts,
      showSubscriptionsPublic,
      showSubscribersPublic,
      showSubscribingPublic,
      subscriptionPriceNgn,
      allowTags,
      messagePrivacy,
    } = req.body || {};
    if (
      accountType === undefined &&
      typeof showLocationOnPosts !== 'boolean' &&
      typeof showSubscriptionsPublic !== 'boolean' &&
      typeof showSubscribersPublic !== 'boolean' &&
      typeof showSubscribingPublic !== 'boolean' &&
      subscriptionPriceNgn === undefined &&
      typeof allowTags !== 'boolean' &&
      messagePrivacy === undefined
    ) {
      return res.status(400).json({ error: 'Provide at least one setting to update.' });
    }

    if (typeof allowTags === 'boolean') {
      await db.run('UPDATE users SET allow_tags = ? WHERE id = ?', allowTags ? 1 : 0, req.user.id);
    }
    if (messagePrivacy !== undefined) {
      if (!['everyone', 'following', 'verified'].includes(messagePrivacy)) {
        return res.status(400).json({ error: 'Message privacy must be everyone, following, or verified.' });
      }
      await db.run('UPDATE users SET message_privacy = ? WHERE id = ?', messagePrivacy, req.user.id);
    }

    let effectiveRole = req.user.role;
    if (accountType !== undefined) {
      if (accountType !== 'creator' && accountType !== 'member') {
        return res.status(400).json({ error: 'Account type must be either creator or member.' });
      }
      effectiveRole = accountType === 'creator' ? 'provider' : 'client';
      await db.run('UPDATE users SET role = ? WHERE id = ?', effectiveRole, req.user.id);
    }

    if (subscriptionPriceNgn !== undefined) {
      if (effectiveRole === 'client') {
        return res.status(403).json({
          error: 'Switch to a Creator account first to enable subscriptions and set a monthly price.',
        });
      }
      const price = Math.round(Number(subscriptionPriceNgn));
      if (!Number.isFinite(price) || price < 500 || price > 500000) {
        return res.status(400).json({ error: 'Subscription price must be between ₦500 and ₦500,000 per month.' });
      }
      await db.run('UPDATE users SET subscription_price_ngn = ? WHERE id = ?', price, req.user.id);
    }
    if (typeof showLocationOnPosts === 'boolean') {
      await db.run('UPDATE users SET show_location_on_posts = ? WHERE id = ?', 
        showLocationOnPosts ? 1 : 0,
        req.user.id
      );
    }
    if (typeof showSubscriptionsPublic === 'boolean') {
      const val = showSubscriptionsPublic ? 1 : 0;
      await db.run(
        'UPDATE users SET show_subscriptions_public = ?, show_subscribers_public = ?, show_subscribing_public = ? WHERE id = ?'
      , val, val, val, req.user.id);
    }
    if (typeof showSubscribersPublic === 'boolean') {
      await db.run('UPDATE users SET show_subscribers_public = ? WHERE id = ?', 
        showSubscribersPublic ? 1 : 0,
        req.user.id
      );
    }
    if (typeof showSubscribingPublic === 'boolean') {
      await db.run('UPDATE users SET show_subscribing_public = ? WHERE id = ?', 
        showSubscribingPublic ? 1 : 0,
        req.user.id
      );
    }
    if (typeof showSubscribersPublic === 'boolean' || typeof showSubscribingPublic === 'boolean') {
      await db.run(`
        UPDATE users
        SET show_subscriptions_public = CASE
          WHEN show_subscribers_public = 1 OR show_subscribing_public = 1 THEN 1
          ELSE 0
        END
        WHERE id = ?
      `, req.user.id);
    }
    const updated = await db.get(`
      SELECT id, email, phone, role, display_alias, username, username_change_count,
             city, precise_location, bio, avatar_url, banner_url, show_location_on_posts,
             show_subscriptions_public, show_subscribers_public, show_subscribing_public,
             subscription_price_ngn, dob, kyc_status, created_at
      FROM users WHERE id = ?
    `, req.user.id);
    if (updated && (!updated.phone || updated.phone.startsWith('unset:'))) updated.phone = '';
    res.json({ user: updated });
  });

  app.post('/api/settings/pins', requireAuth, sensitiveLimiter, async (req, res) => {
    const { safePin, duressPin } = req.body || {};
    if (!/^\d{4,6}$/.test(String(safePin || '')) || !/^\d{4,6}$/.test(String(duressPin || ''))) {
      return res.status(400).json({ error: 'Both Safe PIN and Duress PIN must be 4–6 digits.' });
    }
    if (String(safePin) === String(duressPin)) {
      return res.status(400).json({ error: 'Safe PIN and Silent Duress PIN must be different.' });
    }
    await db.run(
      'UPDATE users SET safe_pin_hash = ?, duress_pin_hash = ?, safety_pins_configured = 1 WHERE id = ?',
      hashSecret(String(safePin)),
      hashSecret(String(duressPin)),
      req.user.id
    );
    await logSecurityEvent(db, {
      eventType: 'SAFETY_PINS_UPDATED',
      severity: 'info',
      userId: req.user.id,
      req,
    });
    res.json({ updated: true, safety_pins_configured: true });
  });

  // ---------------------------------------------------------------------------
  // 8. BLOCK, REPORT & DIRECT IN-CHAT WALLET PAYMENT (INSTANT OR ESCROW)
  // ---------------------------------------------------------------------------
  app.post('/api/users/:id/block', requireAuth, async (req, res) => {
    const targetId = req.params.id;
    if (targetId === req.user.id) {
      return res.status(400).json({ error: 'You cannot block yourself.' });
    }
    const existing = await db.get('SELECT 1 FROM user_blocks WHERE blocker_id = ? AND blocked_id = ?', req.user.id, targetId);
    if (existing) {
      await db.run('DELETE FROM user_blocks WHERE blocker_id = ? AND blocked_id = ?', req.user.id, targetId);
      return res.json({ blocked: false });
    }
    await db.run('INSERT INTO user_blocks (blocker_id, blocked_id, created_at) VALUES (?, ?, ?)', 
      req.user.id,
      targetId,
      new Date().toISOString()
    );
    res.json({ blocked: true });
  });

  app.post('/api/users/:id/report', requireAuth, async (req, res) => {
    const targetId = req.params.id;
    if (targetId === req.user.id) {
      return res.status(400).json({ error: 'You cannot report your own account.' });
    }
    const target = await db.get('SELECT id FROM users WHERE id = ?', targetId);
    if (!target) {
      return res.status(404).json({ error: 'User not found.' });
    }
    const reason = String(req.body?.reason || '').trim();
    const details = String(req.body?.details || '').trim().slice(0, 500);
    if (!reason) {
      return res.status(400).json({ error: 'Please select a reason for your report.' });
    }
    const id = generateId();
    await db.run(`
      INSERT INTO user_reports (id, reporter_id, reported_id, reason, details, created_at)
      VALUES (?, ?, ?, ?, ?, ?)
    `, id, req.user.id, targetId, reason, details, new Date().toISOString());
    res.status(201).json({ id, submitted: true });
  });

  const transferSchema = z.object({
    recipientId: z.string().min(1),
    amountNgn: z.number().int().min(1000, 'Minimum payment is ₦1,000').max(10000000),
    mode: z.enum(['ESCROW', 'INSTANT']).default('ESCROW'),
    note: z.string().max(140).optional().default(''),
  });

  app.post('/api/wallet/transfer', requireAuth, sensitiveLimiter, async (req, res) => {
    const parsed = transferSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid payment details' });
    }
    const { recipientId, amountNgn, mode, note } = parsed.data;
    if (recipientId === req.user.id) {
      return res.status(400).json({ error: 'You cannot pay yourself.' });
    }
    const recipient = await db.get('SELECT id, display_alias, username FROM users WHERE id = ?', recipientId);
    if (!recipient) return res.status(404).json({ error: 'Recipient not found.' });

    const blocked = await db.get(
      'SELECT 1 FROM user_blocks WHERE (blocker_id = ? AND blocked_id = ?) OR (blocker_id = ? AND blocked_id = ?)',
      req.user.id, recipientId, recipientId, req.user.id
    );
    if (blocked) {
      return res.status(403).json({ error: 'Payments are disabled for blocked conversations.' });
    }

    const now = new Date().toISOString();
    const ref = `BOO-PAY-${Math.floor(100000 + Math.random() * 900000)}`;
    const cleanNote = note.trim();
    const msgId = generateId();
    const escrowId = mode === 'ESCROW' ? generateId() : null;
    const receiptMeta = JSON.stringify({ amountNgn, mode, reference: ref, note: cleanNote, escrowId });

    const txResult = await db.transaction(async (tx) => {
      const idemp = await readWalletIdempotency(req, 'transfer', tx);
      if (idemp?.hit) return { statusCode: idemp.statusCode, payload: idemp.payload, hit: true };

      await ensureWallet(req.user.id, tx);
      await ensureWallet(recipientId, tx);

      // Atomic conditional balance debit prevents TOCTOU double-spend races
      const debit = await tx.run(
        'UPDATE wallets SET available_balance_ngn = available_balance_ngn - ?, updated_at = ? WHERE user_id = ? AND available_balance_ngn >= ?',
        amountNgn,
        now,
        req.user.id,
        amountNgn
      );
      if (!debit?.changes) {
        return { statusCode: 400, payload: { error: 'Insufficient wallet balance. Deposit funds in Wallet first.' }, hit: true };
      }
      await tx.run(`
        INSERT INTO wallet_transactions (id, user_id, type, amount_ngn, status, reference, description, channel, created_at)
        VALUES (?, ?, 'TRANSFER_OUT', ?, 'COMPLETED', ?, ?, ?, ?)
      `,
        generateId(),
        req.user.id,
        amountNgn,
        `${ref}-S`,
        `Payment to ${recipient.display_alias} (@${recipient.username})${cleanNote ? ` · ${cleanNote}` : ''}`,
        mode === 'ESCROW' ? 'Safety Escrow' : 'Instant Wallet',
        now
      );

      // Credit recipient (pending escrow or instant available)
      if (mode === 'ESCROW') {
        await tx.run('UPDATE wallets SET pending_balance_ngn = pending_balance_ngn + ?, updated_at = ? WHERE user_id = ?',
          amountNgn,
          now,
          recipientId
        );
        await tx.run(`
          INSERT INTO wallet_transactions (id, user_id, type, amount_ngn, status, reference, description, channel, created_at)
          VALUES (?, ?, 'ESCROW_HOLD', ?, 'PENDING', ?, ?, 'Safety Escrow', ?)
        `,
          generateId(),
          recipientId,
          amountNgn,
          `${ref}-R`,
          `Escrow payment from ${req.user.display_alias} (@${req.user.username})${cleanNote ? ` · ${cleanNote}` : ''}`,
          now
        );
      } else {
        await tx.run('UPDATE wallets SET available_balance_ngn = available_balance_ngn + ?, updated_at = ? WHERE user_id = ?',
          amountNgn,
          now,
          recipientId
        );
        await tx.run(`
          INSERT INTO wallet_transactions (id, user_id, type, amount_ngn, status, reference, description, channel, created_at)
          VALUES (?, ?, 'TRANSFER_IN', ?, 'COMPLETED', ?, ?, 'Instant Wallet', ?)
        `,
          generateId(),
          recipientId,
          amountNgn,
          `${ref}-R`,
          `Payment received from ${req.user.display_alias} (@${req.user.username})${cleanNote ? ` · ${cleanNote}` : ''}`,
          now
        );
      }

      // Drop a structured payment receipt bubble directly into the chat
      await tx.run(`
        INSERT INTO messages (id, sender_id, recipient_id, body, media_type, media_data, duration_sec, edited_at, is_read, created_at)
        VALUES (?, ?, ?, ?, 'payment', ?, NULL, NULL, 0, ?)
      `, msgId, req.user.id, recipientId, cleanNote || `₦${amountNgn.toLocaleString('en-NG')} payment`, receiptMeta, now);

      let escrowRecord = null;
      if (mode === 'ESCROW' && escrowId) {
        await tx.run(`
          INSERT INTO escrow_payments (id, reference, payer_id, recipient_id, amount_ngn, note, message_id, status, created_at)
          VALUES (?, ?, ?, ?, ?, ?, ?, 'HELD', ?)
        `, escrowId, ref, req.user.id, recipientId, amountNgn, cleanNote, msgId, now);
        escrowRecord = await tx.get('SELECT * FROM escrow_payments WHERE id = ?', escrowId);
      }

      const updatedSenderWallet = await tx.get('SELECT * FROM wallets WHERE user_id = ?', req.user.id);
      const message = await tx.get('SELECT * FROM messages WHERE id = ?', msgId);
      const payload = { reference: ref, wallet: updatedSenderWallet, escrow: escrowRecord, message: { ...message, escrow: escrowRecord } };
      await storeWalletIdempotency(idemp?.scopedKey, req.user.id, 'transfer', 201, payload, tx);
      return { statusCode: 201, payload, hit: false };
    });

    if (txResult.hit) {
      return res.status(txResult.statusCode).json(txResult.payload);
    }

    await createNotification(db, {
      userId: recipientId,
      actorId: req.user.id,
      type: 'MESSAGE',
      title: mode === 'ESCROW' ? 'Escrow Payment Held' : 'Payment Received',
      body:
        mode === 'ESCROW'
          ? `${req.user.display_alias} placed ₦${amountNgn.toLocaleString('en-NG')} in Safety Escrow. Pending until service is confirmed.`
          : `${req.user.display_alias} sent ₦${amountNgn.toLocaleString('en-NG')} (Instant).`,
      targetId: req.user.id,
    });

    res.status(txResult.statusCode).json(txResult.payload);
  });

  // Recipient marks service as delivered/rendered (notifies payer to confirm & release)
  app.post('/api/escrow/:id/deliver', requireAuth, sensitiveLimiter, async (req, res) => {
    const escrow = await db.get('SELECT * FROM escrow_payments WHERE id = ?', req.params.id);
    if (!escrow) return res.status(404).json({ error: 'Escrow payment not found.' });
    if (escrow.recipient_id !== req.user.id) {
      return res.status(403).json({ error: 'Only the service provider can mark service as delivered.' });
    }
    const now = new Date().toISOString();
    const upd = await db.run(
      `UPDATE escrow_payments SET status = 'DELIVERED', delivered_at = ? WHERE id = ? AND recipient_id = ? AND status = 'HELD'`,
      now,
      escrow.id,
      req.user.id
    );
    if (!upd?.changes) {
      return res.status(400).json({ error: `Cannot mark delivered from status ${escrow.status}.` });
    }

    await createNotification(db, {
      userId: escrow.payer_id,
      actorId: req.user.id,
      type: 'MESSAGE',
      title: 'Confirm Service & Release Escrow',
      body: `${req.user.display_alias} marked your ₦${escrow.amount_ngn.toLocaleString('en-NG')} booking as done. Confirm in chat to release funds.`,
      targetId: req.user.id,
    });

    const updated = await db.get('SELECT * FROM escrow_payments WHERE id = ?', escrow.id);
    res.json({ escrow: updated });
  });

  // Payer confirms service was rendered and releases pending escrow funds to recipient's available wallet
  app.post('/api/escrow/:id/release', requireAuth, sensitiveLimiter, async (req, res) => {
    const now = new Date().toISOString();
    const txResult = await db.transaction(async (tx) => {
      const escrow = await tx.get('SELECT * FROM escrow_payments WHERE id = ?', req.params.id);
      if (!escrow) return { statusCode: 404, payload: { error: 'Escrow payment not found.' }, escrow: null };
      if (escrow.payer_id !== req.user.id) {
        return { statusCode: 403, payload: { error: 'Only the payer can confirm service and release escrow funds.' }, escrow: null };
      }

      // Atomic conditional transition FIRST prevents concurrent release race conditions
      const claim = await tx.run(
        `UPDATE escrow_payments SET status = 'RELEASED', released_at = ?, resolved_at = ? WHERE id = ? AND payer_id = ? AND status IN ('HELD', 'DELIVERED')`,
        now,
        now,
        escrow.id,
        req.user.id
      );
      if (!claim?.changes) {
        return { statusCode: 400, payload: { error: `Escrow cannot be released from status ${escrow.status}.` }, escrow: null };
      }

      await ensureWallet(escrow.recipient_id, tx);
      await tx.run(`
        UPDATE wallets
        SET pending_balance_ngn = CASE WHEN pending_balance_ngn > ? THEN pending_balance_ngn - ? ELSE 0 END,
            available_balance_ngn = available_balance_ngn + ?,
            updated_at = ?
        WHERE user_id = ?
      `, escrow.amount_ngn, escrow.amount_ngn, escrow.amount_ngn, now, escrow.recipient_id);

      await tx.run(`
        INSERT INTO wallet_transactions (id, user_id, type, amount_ngn, status, reference, description, channel, created_at)
        VALUES (?, ?, 'ESCROW_RELEASE', ?, 'COMPLETED', ?, ?, 'Safety Escrow', ?)
      `,
        generateId(),
        escrow.recipient_id,
        escrow.amount_ngn,
        `${escrow.reference}-REL`,
        `Escrow confirmed & released by ${req.user.display_alias} (@${req.user.username})`,
        now
      );

      const updated = await tx.get('SELECT * FROM escrow_payments WHERE id = ?', escrow.id);
      return { statusCode: 200, payload: { escrow: updated }, escrow };
    });

    if (!txResult.escrow) {
      return res.status(txResult.statusCode).json(txResult.payload);
    }

    await createNotification(db, {
      userId: txResult.escrow.recipient_id,
      actorId: req.user.id,
      type: 'MESSAGE',
      title: 'Escrow Funds Released',
      body: `${req.user.display_alias} confirmed service & released ₦${txResult.escrow.amount_ngn.toLocaleString('en-NG')} to your available balance.`,
      targetId: req.user.id,
    });

    res.json(txResult.payload);
  });

  // Either party can dispute an escrow payment to freeze funds and prevent scamming
  app.post('/api/escrow/:id/dispute', requireAuth, sensitiveLimiter, async (req, res) => {
    const escrow = await db.get('SELECT * FROM escrow_payments WHERE id = ?', req.params.id);
    if (!escrow) return res.status(404).json({ error: 'Escrow payment not found.' });
    if (escrow.payer_id !== req.user.id && escrow.recipient_id !== req.user.id) {
      return res.status(403).json({ error: 'Not authorized for this escrow payment.' });
    }
    const reason = String(req.body?.reason || 'Service not rendered / dispute opened').trim().slice(0, 300);
    const now = new Date().toISOString();
    const claim = await db.run(
      `UPDATE escrow_payments SET status = 'DISPUTED', dispute_reason = ?, disputed_at = ? WHERE id = ? AND status IN ('HELD', 'DELIVERED')`,
      reason,
      now,
      escrow.id
    );
    if (!claim?.changes) {
      return res.status(400).json({ error: `Escrow cannot be disputed from status ${escrow.status}.` });
    }

    const otherId = escrow.payer_id === req.user.id ? escrow.recipient_id : escrow.payer_id;
    await db.run(`
      INSERT INTO user_reports (id, reporter_id, reported_id, reason, details, created_at)
      VALUES (?, ?, ?, 'Escrow payment dispute', ?, ?)
    `, generateId(), req.user.id, otherId, `Ref ${escrow.reference} (₦${escrow.amount_ngn}): ${reason}`, now);

    await createNotification(db, {
      userId: otherId,
      actorId: req.user.id,
      type: 'SAFETY',
      title: 'Escrow Payment Frozen (Dispute)',
      body: `₦${escrow.amount_ngn.toLocaleString('en-NG')} (${escrow.reference}) has been frozen for safety review: ${reason}`,
      targetId: req.user.id,
    });

    const updated = await db.get('SELECT * FROM escrow_payments WHERE id = ?', escrow.id);
    res.json({ escrow: updated });
  });

  // Recipient can refund a pending escrow payment back to the payer
  app.post('/api/escrow/:id/refund', requireAuth, sensitiveLimiter, async (req, res) => {
    const now = new Date().toISOString();
    const txResult = await db.transaction(async (tx) => {
      const escrow = await tx.get('SELECT * FROM escrow_payments WHERE id = ?', req.params.id);
      if (!escrow) return { statusCode: 404, payload: { error: 'Escrow payment not found.' }, escrow: null };
      if (escrow.recipient_id !== req.user.id) {
        return { statusCode: 403, payload: { error: 'Only the recipient can issue a direct escrow refund.' }, escrow: null };
      }

      // Atomic conditional transition FIRST prevents concurrent refund race conditions
      const claim = await tx.run(
        `UPDATE escrow_payments SET status = 'REFUNDED', resolved_at = ? WHERE id = ? AND recipient_id = ? AND status IN ('HELD', 'DELIVERED', 'DISPUTED')`,
        now,
        escrow.id,
        req.user.id
      );
      if (!claim?.changes) {
        return { statusCode: 400, payload: { error: `Escrow cannot be refunded from status ${escrow.status}.` }, escrow: null };
      }

      await ensureWallet(escrow.payer_id, tx);
      await ensureWallet(escrow.recipient_id, tx);

      await tx.run(`
        UPDATE wallets
        SET pending_balance_ngn = CASE WHEN pending_balance_ngn > ? THEN pending_balance_ngn - ? ELSE 0 END, updated_at = ?
        WHERE user_id = ?
      `, escrow.amount_ngn, escrow.amount_ngn, now, escrow.recipient_id);

      await tx.run(`
        UPDATE wallets
        SET available_balance_ngn = available_balance_ngn + ?, updated_at = ?
        WHERE user_id = ?
      `, escrow.amount_ngn, now, escrow.payer_id);

      await tx.run(`
        INSERT INTO wallet_transactions (id, user_id, type, amount_ngn, status, reference, description, channel, created_at)
        VALUES (?, ?, 'ESCROW_REFUND', ?, 'COMPLETED', ?, ?, 'Safety Escrow', ?)
      `,
        generateId(),
        escrow.payer_id,
        escrow.amount_ngn,
        `${escrow.reference}-REF`,
        `Escrow refunded by ${req.user.display_alias} (@${req.user.username})`,
        now
      );

      const updated = await tx.get('SELECT * FROM escrow_payments WHERE id = ?', escrow.id);
      return { statusCode: 200, payload: { escrow: updated }, escrow };
    });

    if (!txResult.escrow) {
      return res.status(txResult.statusCode).json(txResult.payload);
    }

    await createNotification(db, {
      userId: txResult.escrow.payer_id,
      actorId: req.user.id,
      type: 'MESSAGE',
      title: 'Escrow Payment Refunded',
      body: `${req.user.display_alias} refunded ₦${txResult.escrow.amount_ngn.toLocaleString('en-NG')} back to your available wallet.`,
      targetId: req.user.id,
    });

    res.json(txResult.payload);
  });

  // ---------------------------------------------------------------------------
  // 9. DYNAMIC SHAREABLE POST URLs (/p/:postId) — UNIQUE SEO/OG PREVIEW + APP DEEP LINK
  // ---------------------------------------------------------------------------
  const escapeHtml = (str = '') =>
    String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');

  const getPublicOrigin = (req) => sanitizePublicOrigin(req, { isProd });
  // Media/API asset URLs must point at the host that actually serves /api/*
  const getMediaOrigin = (req) => sanitizePublicOrigin(req, { isProd, allowBackendHost: true });

  const loadSharePost = async (postId) => {
    const raw = await db.get(`
      SELECT
        p.id, p.post_type, p.original_post_id, p.content, p.media_url, p.media_items,
        p.subscribers_only, p.created_at,
        u.display_alias as author_alias, u.username as author_username, u.avatar_url as author_avatar, u.org_verified as author_org_verified
      FROM posts p
      JOIN users u ON u.id = p.author_id
      WHERE p.id = ? AND COALESCE(p.is_deleted, 0) = 0
    `, postId);
    if (!raw) return null;
    if (raw.post_type === 'REPOST' && raw.original_post_id) {
      const orig = await db.get(`
        SELECT
          p.id, p.post_type, p.original_post_id, p.content, p.media_url, p.media_items,
          p.subscribers_only, p.created_at,
          u.display_alias as author_alias, u.username as author_username, u.avatar_url as author_avatar, u.org_verified as author_org_verified
        FROM posts p
        JOIN users u ON u.id = p.author_id
        WHERE p.id = ? AND COALESCE(p.is_deleted, 0) = 0
      `, raw.original_post_id);
      if (!orig) return null;
      return orig;
    }
    return raw;
  };

  const sendDataUriOrRedirect = (res, url) => {
    if (!url) return false;
    const match = /^data:((?:image|video)\/[a-zA-Z0-9.+-]+);base64,(.+)$/s.exec(url);
    if (match) {
      const mime = match[1].toLowerCase();
      if (!isSafeMediaMime(mime)) return false;
      const buf = Buffer.from(match[2], 'base64');
      res.setHeader('Content-Type', mime);
      res.setHeader('X-Content-Type-Options', 'nosniff');
      res.setHeader('Content-Security-Policy', "default-src 'none'; sandbox");
      res.setHeader('Cache-Control', 'public, max-age=3600');
      res.send(buf);
      return true;
    }
    if (url.startsWith('http://') || url.startsWith('https://')) {
      const check = validateSafeBrowserUrl(url);
      if (!check.ok) return false;
      res.redirect(302, check.normalized);
      return true;
    }
    return false;
  };

  const getMediaAspect = (mediaItem) => {
    if (!mediaItem) return { width: 400, height: 400, isPortrait: false };
    const w = Number(mediaItem.width || 0);
    const h = Number(mediaItem.height || 0);
    if (w > 0 && h > 0) {
      if (h > w * 1.08) return { width: 900, height: 1200, isPortrait: true };
      return { width: 1200, height: 900, isPortrait: false };
    }
    // Videos on mobile default to portrait 3:4; images default to clean rectangular 4:3
    if (mediaItem.type === 'video') return { width: 900, height: 1200, isPortrait: true };
    return { width: 1200, height: 900, isPortrait: false };
  };

  const computePostPreviewVersion = (post, firstMedia) => {
    const isLocked = Boolean(post?.subscribers_only);
    if (isLocked) return computePreviewVersion('locked', post.id, post.edited_at || post.created_at);
    if (firstMedia) {
      return computePreviewVersion(
        post.id,
        firstMedia.type,
        firstMedia.poster ? firstMedia.poster.slice(0, 96) : '',
        firstMedia.url ? `${firstMedia.url.length}:${firstMedia.url.slice(0, 96)}` : '',
        post.edited_at || post.created_at
      );
    }
    return computePreviewVersion('text', post.id, post.author_avatar ? `${post.author_avatar.length}:${post.author_avatar.slice(0, 64)}` : '', post.edited_at || post.created_at);
  };

  // Unique OG Preview Image for each post (strict first-media rule, video cover + play overlay, raster fallbacks)
  app.get('/api/og/post/:postId/image', async (req, res) => {
    const post = await loadSharePost(req.params.postId);
    if (!post) {
      return res.status(404).end();
    }

    const isLocked = Boolean(post.subscribers_only);
    const mediaList = isLocked ? [] : parseMediaItems(post.media_items, post.media_url);
    const firstMedia = mediaList[0] || null;
    const version = computePostPreviewVersion(post, firstMedia);
    const etag = `W/"post-${post.id}-${version}"`;
    const cacheHeader = req.query.v
      ? 'public, max-age=86400, immutable'
      : 'public, max-age=300, stale-while-revalidate=3600';

    if (req.headers['if-none-match'] === etag) {
      res.setHeader('ETag', etag);
      res.setHeader('Cache-Control', cacheHeader);
      return res.status(304).end();
    }

    res.setHeader('ETag', etag);
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Content-Security-Policy', "default-src 'none'; sandbox");

    // 0. Subscriber-only posts: never expose private media or author avatar
    if (isLocked) {
      const lockedPng = generateBrandedFallbackPng({ width: 640, height: 400, mode: 'locked' });
      res.setHeader('Content-Type', 'image/png');
      res.setHeader('Cache-Control', cacheHeader);
      return res.send(lockedPng);
    }

    // 1. First media is image -> serve exact first image (never 2nd/3rd)
    if (firstMedia && firstMedia.type === 'image') {
      if (sendDataUriOrRedirect(res, firstMedia.url)) {
        return;
      }
    }

    // 2. First media is video -> serve video cover / extracted frame with translucent play button overlay (never another image)
    if (firstMedia && firstMedia.type === 'video') {
      const cover = await extractVideoCoverWithPlayOverlay({
        postId: post.id,
        version,
        videoUrl: firstMedia.url,
        posterUrl: firstMedia.poster,
        isProd,
      });
      if (cover?.buffer) {
        res.setHeader('Content-Type', cover.contentType || 'image/jpeg');
        res.setHeader('Cache-Control', cacheHeader);
        return res.send(cover.buffer);
      }
      if (firstMedia.poster && sendDataUriOrRedirect(res, firstMedia.poster)) {
        return;
      }
      const { width, height } = getMediaAspect(firstMedia);
      const videoFallbackPng = generateBrandedFallbackPng({
        width: Math.min(width, 640),
        height: Math.min(height, 640),
        mode: 'video',
      });
      res.setHeader('Content-Type', 'image/png');
      res.setHeader('Cache-Control', cacheHeader);
      return res.send(videoFallbackPng);
    }

    // 3. Text-only post -> serve author's profile picture or Boo-branded raster PNG monogram
    if (sendDataUriOrRedirect(res, post.author_avatar)) {
      return;
    }

    const initials = (post.author_alias || post.author_username || 'B').slice(0, 2);
    const avatarPng = generateBrandedFallbackPng({ width: 400, height: 400, initials, mode: 'monogram' });
    res.setHeader('Content-Type', 'image/png');
    res.setHeader('Cache-Control', cacheHeader);
    return res.send(avatarPng);
  });

  // Video stream endpoint for og:video tags on video posts
  app.get('/api/og/post/:postId/video', async (req, res) => {
    const post = await loadSharePost(req.params.postId);
    if (!post || post.subscribers_only) return res.status(404).end();
    const mediaList = parseMediaItems(post.media_items, post.media_url);
    const firstMedia = mediaList[0] || null;
    if (firstMedia?.type === 'video' && sendDataUriOrRedirect(res, firstMedia.url)) {
      return;
    }
    return res.status(404).end();
  });

  // Shareable Post Landing Page: Dynamic Open Graph / SEO tags + Android App Deep Link + Web Login Fallback
  app.get('/p/:postId', async (req, res) => {
    const safeId = String(req.params.postId || '').replace(/[^a-zA-Z0-9_-]/g, '');
    const origin = getPublicOrigin(req);
    const webUrl = `${origin}/?post=${encodeURIComponent(safeId)}`;
    const post = safeId ? await loadSharePost(safeId) : null;

    if (!post) {
      return res.redirect(302, origin);
    }

    const isLocked = Boolean(post.subscribers_only);
    const mediaList = isLocked ? [] : parseMediaItems(post.media_items, post.media_url);
    const firstMedia = mediaList[0] || null;
    const hasMedia = Boolean(firstMedia);
    const isVideo = firstMedia?.type === 'video';
    const version = computePostPreviewVersion(post, firstMedia);

    const captionLine = isLocked ? '' : String(post.content || '').trim().split(/\n/)[0].trim();
    const title = isLocked
      ? `Subscriber-only post by ${post.author_alias} on Boo`
      : captionLine
        ? `${captionLine.length > 90 ? `${captionLine.slice(0, 87)}…` : captionLine} · ${post.author_alias} on Boo`
        : `${post.author_alias} (@${post.author_username}) on Boo`;
    const rawText = isLocked
      ? `Subscriber-only post by ${post.author_alias} on Boo. Sign in or subscribe to view.`
      : (post.content || '').trim() || (isVideo ? `Watch ${post.author_alias}'s video on Boo.` : `View ${post.author_alias}'s post on Boo.`);
    const description = rawText.length > 200 ? `${rawText.slice(0, 197)}…` : rawText;

    const ogImageUrl = `${origin}/api/og/post/${encodeURIComponent(post.id)}/image?v=${encodeURIComponent(version)}`;
    const ogVideoUrl = isVideo ? `${origin}/api/og/post/${encodeURIComponent(post.id)}/video?v=${encodeURIComponent(version)}` : '';
    const aspect = isLocked
      ? { width: 640, height: 400 }
      : hasMedia
        ? getMediaAspect(firstMedia)
        : { width: 400, height: 400 };
    const twitterCard = hasMedia && !isLocked ? 'summary_large_image' : 'summary';
    const androidIntentUrl = `intent://p/${encodeURIComponent(post.id)}#Intent;scheme=boo;package=ng.boo.app;S.browser_fallback_url=${encodeURIComponent(webUrl)};end`;

    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.setHeader('Cache-Control', 'public, max-age=300, stale-while-revalidate=3600');
    return res.send(
      renderOgPageHtml({
        title,
        description,
        canonicalUrl: `${origin}/p/${post.id}`,
        imageUrl: ogImageUrl,
        imageWidth: aspect.width,
        imageHeight: aspect.height,
        imageAlt: title,
        ogType: isVideo ? 'video.other' : 'article',
        twitterCard,
        videoUrl: ogVideoUrl,
        webUrl,
        androidIntentUrl,
        headingText: `Opening post by ${post.author_alias}…`,
        buttonLabel: 'Open in Boo',
      })
    );
  });

  // ---------------------------------------------------------------------------
  // 10. BOO SOUNDS / MUSIC API (Apple/iTunes Catalogue API — same source as Vibra_Music)
  // ---------------------------------------------------------------------------
  let trendingMusicCache = { ts: 0, tracks: [] };
  const mapItunesTrack = (r) => ({
    id: String(r.trackId || generateId()),
    title: r.trackName || 'Untitled Track',
    artist: r.artistName || 'Unknown Artist',
    album: r.collectionName || '',
    artworkUrl: typeof r.artworkUrl100 === 'string' ? r.artworkUrl100.replace('100x100bb', '300x300bb') : '',
    previewUrl: r.previewUrl || '',
    durationSec: r.trackTimeMillis ? Math.round(r.trackTimeMillis / 1000) : 30,
  });

  const queryItunesCatalogue = async (term, limit = 25) => {
    const url = `https://itunes.apple.com/search?term=${encodeURIComponent(term)}&media=music&entity=song&country=NG&limit=${limit}`;
    const resp = await fetch(url, {
      headers: {
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0 Safari/537.36',
      },
    });
    if (!resp.ok) return [];
    const data = await resp.json();
    const rows = Array.isArray(data?.results) ? data.results : [];
    return rows.filter((r) => Boolean(r.previewUrl)).map(mapItunesTrack);
  };

  app.get('/api/music/trending', requireAuth, async (_req, res) => {
    try {
      if (trendingMusicCache.tracks.length > 0 && Date.now() - trendingMusicCache.ts < 30 * 60_000) {
        return res.json({ tracks: trendingMusicCache.tracks });
      }
      const queries = ['BNXN', 'Burna Boy', 'Wizkid', 'Rema', 'Ayra Starr', 'Asake', 'Tems'];
      const batches = await Promise.all(queries.map((q) => queryItunesCatalogue(q, 5).catch(() => [])));
      const seen = new Set();
      const merged = [];
      for (let i = 0; i < 5; i++) {
        for (const batch of batches) {
          const item = batch[i];
          if (item && !seen.has(item.id)) {
            seen.add(item.id);
            merged.push(item);
          }
        }
      }
      trendingMusicCache = { ts: Date.now(), tracks: merged.slice(0, 28) };
      res.json({ tracks: trendingMusicCache.tracks });
    } catch (err) {
      res.status(502).json({ error: 'Unable to fetch sounds right now.', tracks: [] });
    }
  });

  app.get('/api/music/search', requireAuth, async (req, res) => {
    const q = String(req.query.q || '').trim();
    if (!q) {
      return res.json({ tracks: trendingMusicCache.tracks || [] });
    }
    try {
      const tracks = await queryItunesCatalogue(q, 25);
      res.json({ tracks });
    } catch {
      res.status(502).json({ error: 'Unable to search sounds right now.', tracks: [] });
    }
  });

  // ---------------------------------------------------------------------------
  // 11. ONBOARDING: INTERESTS & WHO TO FOLLOW
  // ---------------------------------------------------------------------------
  app.post('/api/onboarding/interests', requireAuth, async (req, res) => {
    const interests = Array.isArray(req.body?.interests)
      ? req.body.interests.map((x) => String(x || '').trim()).filter(Boolean).slice(0, 20)
      : [];
    try {
      await db.run('ALTER TABLE users ADD COLUMN interests TEXT DEFAULT \'[]\'');
    } catch {
      // Column already exists
    }
    try {
      await db.run('UPDATE users SET interests = ? WHERE id = ?', JSON.stringify(interests), req.user.id);
    } catch {
      // Ignore if schema does not allow alter
    }
    res.json({ ok: true, interests });
  });

  app.get('/api/onboarding/suggestions', requireAuth, async (req, res) => {
    const rawInterests = String(req.query.interests || '').trim();
    const interestTerms = rawInterests
      .split(',')
      .map((s) => s.trim().toLowerCase())
      .filter((s) => s.length >= 2);
    const viewerLocation = String(req.query.location || req.user.city || req.user.precise_location || '')
      .trim()
      .toLowerCase();
    const locationTokens = viewerLocation
      .split(/[\s,/]+/)
      .map((t) => t.trim())
      .filter((t) => t.length >= 3);

    const candidates = await db.all(`
      SELECT
        u.id, u.email, u.display_alias, u.username, u.avatar_url, u.bio,
        u.interests, u.city, u.precise_location,
        u.kyc_status, u.org_verified,
        (SELECT COUNT(*) FROM follows f WHERE f.target_user_id = u.id) as followers_count,
        (SELECT COUNT(*) FROM posts p WHERE p.author_id = u.id) as posts_count,
        EXISTS(SELECT 1 FROM follows f2 WHERE f2.follower_id = ? AND f2.target_user_id = u.id) as is_following
      FROM users u
      WHERE u.id != ?
      ORDER BY CASE WHEN LOWER(u.email) = 'fortuneema7@gmail.com' THEN 0 ELSE 1 END
      LIMIT 120
    `, req.user.id, req.user.id);

    // Pinned #1 account: fortuneema7@gmail.com
    const pinnedIdx = candidates.findIndex(
      (u) => String(u.email || '').toLowerCase() === 'fortuneema7@gmail.com'
    );
    const pinned = pinnedIdx >= 0 ? candidates.splice(pinnedIdx, 1)[0] : null;

    // Score remaining accounts by interest match + user location + popularity
    const scored = candidates.map((u) => {
      const hay = `${u.display_alias || ''} ${u.username || ''} ${u.bio || ''} ${u.interests || ''}`.toLowerCase();
      let interestHits = 0;
      for (const term of interestTerms) {
        const words = term.split(/[\s&/]+/).filter((w) => w.length >= 3);
        if (words.some((w) => hay.includes(w))) interestHits += 1;
      }

      const candLoc = `${u.city || ''} ${u.precise_location || ''}`.toLowerCase();
      let locationBoost = 0;
      if (viewerLocation && candLoc) {
        if (candLoc.includes(viewerLocation) || (u.city && viewerLocation.includes(String(u.city).toLowerCase()))) {
          locationBoost = 40;
        } else if (locationTokens.some((tok) => candLoc.includes(tok))) {
          locationBoost = 25;
        }
      }

      const followers = Number(u.followers_count || 0);
      const posts = Number(u.posts_count || 0);
      const verifiedBoost = u.org_verified ? 12 : u.kyc_status === 'VERIFIED' ? 6 : 0;
      const score = interestHits * 50 + locationBoost + followers * 3 + posts + verifiedBoost;
      return { ...u, _score: score };
    });
    scored.sort((a, b) => b._score - a._score);

    const ordered = [...(pinned ? [pinned] : []), ...scored.slice(0, pinned ? 9 : 10)];
    const enriched = await Promise.all(
      ordered.map(async (u) => ({
        id: u.id,
        display_alias: u.display_alias,
        username: u.username,
        avatar_url: u.avatar_url,
        bio: u.bio || '',
        kyc_status: u.kyc_status,
        org_verified: Boolean(u.org_verified),
        affiliated_org: await getAffiliatedOrg(u.id),
        followers_count: Number(u.followers_count || 0),
        is_following: Boolean(u.is_following),
        is_featured: String(u.email || '').toLowerCase() === 'fortuneema7@gmail.com',
      }))
    );

    res.json({ accounts: enriched });
  });

  // ---------------------------------------------------------------------------
  // 11b. FAST CACHEABLE BINARY MEDIA STREAMING (/api/media/post & /api/media/avatar)
  // ---------------------------------------------------------------------------
  const sendDataUriBinary = (req, res, dataUri, cacheControl, { isPrivate = false } = {}) => {
    const match = /^data:([a-z0-9+.-]+\/[a-z0-9+.-]+);base64,(.+)$/i.exec(dataUri);
    if (!match) return false;
    const mime = match[1].toLowerCase();
    if (!isSafeMediaMime(mime)) return false;
    const buf = Buffer.from(match[2], 'base64');
    res.setHeader('Content-Type', mime);
    res.setHeader('Cache-Control', isPrivate ? 'private, no-store' : cacheControl);
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Content-Security-Policy', "default-src 'none'; sandbox");
    res.setHeader('Accept-Ranges', 'bytes');
    res.setHeader('Cross-Origin-Resource-Policy', isPrivate ? 'same-site' : 'cross-origin');
    if (!isPrivate) {
      res.setHeader('Access-Control-Allow-Origin', '*');
    }

    const range = req.headers.range;
    if (range) {
      const m = /^bytes=(\d*)-(\d*)$/i.exec(String(range).trim());
      if (m) {
        const start = m[1] ? Number(m[1]) : 0;
        const end = m[2] ? Math.min(buf.length - 1, Number(m[2])) : buf.length - 1;
        if (start >= 0 && start <= end && end < buf.length) {
          const chunk = buf.subarray(start, end + 1);
          res.status(206);
          res.setHeader('Content-Range', `bytes ${start}-${end}/${buf.length}`);
          res.setHeader('Content-Length', chunk.length);
          return res.send(chunk);
        }
      }
    }
    res.setHeader('Content-Length', buf.length);
    return res.send(buf);
  };

  app.get('/api/media/post/:postId/:index', async (req, res) => {
    const postId = String(req.params.postId || '').trim();
    const idx = Math.max(0, Math.min(20, Number.parseInt(req.params.index, 10) || 0));
    const row = postId
      ? await db.get(
          'SELECT media_items, media_url, subscribers_only, COALESCE(is_deleted, 0) as is_deleted, author_id, collab_user_id FROM posts WHERE id = ?',
          postId
        )
      : null;
    if (!row || Number(row.is_deleted) === 1) return res.status(404).end();

    const isLockedMedia = Boolean(row.subscribers_only);
    if (isLockedMedia) {
      let authorized = verifyProtectedMediaSig(postId, idx, req.query?.exp, req.query?.sig);
      if (!authorized) {
        const authHeader = String(req.headers?.authorization || '');
        const bearer = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
        if (bearer) {
          const payload = verifyToken(bearer);
          const viewerId = payload?.sub;
          if (viewerId) {
            if (viewerId === row.author_id || viewerId === row.collab_user_id) {
              authorized = true;
            } else {
              const sub = await db.get(
                'SELECT 1 FROM subscriptions WHERE subscriber_id = ? AND target_user_id = ? AND (expires_at IS NULL OR expires_at > ?)',
                viewerId,
                row.author_id,
                new Date().toISOString()
              );
              authorized = Boolean(sub);
            }
          }
        }
      }
      if (!authorized) {
        return res.status(403).end();
      }
    }

    const items = parseMediaItems(row.media_items, row.media_url);
    const targetUrl = String(items[idx]?.url || (idx === 0 ? row.media_url : '') || '').trim();
    if (!targetUrl) return res.status(404).end();

    if (targetUrl.startsWith('http://') || targetUrl.startsWith('https://')) {
      const check = validateSafeBrowserUrl(targetUrl);
      if (!check.ok) return res.status(400).end();
      return res.redirect(302, check.normalized);
    }
    if (targetUrl.startsWith('data:')) {
      const sent = sendDataUriBinary(req, res, targetUrl, 'public, max-age=31536000, immutable', {
        isPrivate: isLockedMedia,
      });
      if (sent !== false) return;
    }
    return res.status(404).end();
  });

  app.get('/api/media/avatar/:userId', async (req, res) => {
    const userId = String(req.params.userId || '').trim();
    const row = userId ? await db.get('SELECT avatar_url FROM users WHERE id = ?', userId) : null;
    const av = String(row?.avatar_url || '').trim();
    if (!av) return res.status(404).end();
    if (av.startsWith('http://') || av.startsWith('https://')) {
      const check = validateSafeBrowserUrl(av);
      if (!check.ok) return res.status(400).end();
      return res.redirect(302, check.normalized);
    }
    if (av.startsWith('data:')) {
      const sent = sendDataUriBinary(req, res, av, 'public, max-age=300, stale-while-revalidate=3600');
      if (sent !== false) return;
    }
    return res.status(404).end();
  });

  app.get('/api/media/poll/:postId/:optIdx', async (req, res) => {
    const postId = String(req.params.postId || '').trim();
    const idx = Math.max(0, Math.min(3, Number.parseInt(req.params.optIdx, 10) || 0));
    const row = postId ? await db.get('SELECT options_json FROM polls WHERE post_id = ?', postId) : null;
    if (!row) return res.status(404).end();
    let opts = [];
    try {
      opts = JSON.parse(row.options_json || '[]');
    } catch {
      opts = [];
    }
    const img = String(opts[idx]?.image_url || '').trim();
    if (!img) return res.status(404).end();
    if (img.startsWith('http://') || img.startsWith('https://')) {
      const check = validateSafeBrowserUrl(img);
      if (!check.ok) return res.status(400).end();
      return res.redirect(302, check.normalized);
    }
    if (img.startsWith('data:')) {
      const sent = sendDataUriBinary(req, res, img, 'public, max-age=31536000, immutable');
      if (sent !== false) return;
    }
    return res.status(404).end();
  });

  // ---------------------------------------------------------------------------
  // 11c. X-STYLE GIF SEARCH & TRENDING (/api/gifs/trending & /api/gifs/search)
  // ---------------------------------------------------------------------------
  const CURATED_GIFS = [
    { id: 'g-laugh', title: 'Laughing', tags: 'laugh lol haha funny crying reaction', url: 'https://media.giphy.com/media/10JhviFuU2gWD6/giphy.gif', preview: 'https://media.giphy.com/media/10JhviFuU2gWD6/200w.gif' },
    { id: 'g-clap', title: 'Applause', tags: 'clap bravo congrats respect reaction', url: 'https://media.giphy.com/media/l3q2XhfQ8oCkm1Ts4/giphy.gif', preview: 'https://media.giphy.com/media/l3q2XhfQ8oCkm1Ts4/200w.gif' },
    { id: 'g-fire', title: 'Fire', tags: 'fire lit hot amazing wow reaction', url: 'https://media.giphy.com/media/3o72FfM5HJydzafgUE/giphy.gif', preview: 'https://media.giphy.com/media/3o72FfM5HJydzafgUE/200w.gif' },
    { id: 'g-shocked', title: 'Shocked', tags: 'wow omg shocked surprised reaction', url: 'https://media.giphy.com/media/5VKbvrjxpVJCM/giphy.gif', preview: 'https://media.giphy.com/media/5VKbvrjxpVJCM/200w.gif' },
    { id: 'g-mindblown', title: 'Mind Blown', tags: 'mind blown crazy smart genius reaction', url: 'https://media.giphy.com/media/26ufdipQqU2lhNA4g/giphy.gif', preview: 'https://media.giphy.com/media/26ufdipQqU2lhNA4g/200w.gif' },
    { id: 'g-thumbsup', title: 'Approved', tags: 'yes ok nice good thumbs up agree reaction', url: 'https://media.giphy.com/media/111ebonMs90YLu/giphy.gif', preview: 'https://media.giphy.com/media/111ebonMs90YLu/200w.gif' },
    { id: 'g-love', title: 'Love It', tags: 'love heart cute sweet kiss', url: 'https://media.giphy.com/media/26FLdmIp6wJr91JAI/giphy.gif', preview: 'https://media.giphy.com/media/26FLdmIp6wJr91JAI/200w.gif' },
    { id: 'g-dance', title: 'Vibe', tags: 'dance party happy celebrate vibe music', url: 'https://media.giphy.com/media/l0MYt5jPR6QX5pnqM/giphy.gif', preview: 'https://media.giphy.com/media/l0MYt5jPR6QX5pnqM/200w.gif' },
    { id: 'g-popcorn', title: 'Popcorn', tags: 'popcorn watching drama tea funny', url: 'https://media.giphy.com/media/tyqcJoNjNv0Fq/giphy.gif', preview: 'https://media.giphy.com/media/tyqcJoNjNv0Fq/200w.gif' },
    { id: 'g-yes', title: 'Let’s Go', tags: 'yes celebrate win congrats excited', url: 'https://media.giphy.com/media/artj92V8o75VPL7AeQ/giphy.gif', preview: 'https://media.giphy.com/media/artj92V8o75VPL7AeQ/200w.gif' },
    { id: 'g-micdrop', title: 'Mic Drop', tags: 'mic drop boss win cool', url: 'https://media.giphy.com/media/3o7qDSOvfaCO9b3MlO/giphy.gif', preview: 'https://media.giphy.com/media/3o7qDSOvfaCO9b3MlO/200w.gif' },
    { id: 'g-shrug', title: 'Shrug', tags: 'shrug dunno idk funny', url: 'https://media.giphy.com/media/SAHGcjT1jNvDBXsiI8/giphy.gif', preview: 'https://media.giphy.com/media/SAHGcjT1jNvDBXsiI8/200w.gif' },
    { id: 'g-money', title: 'Make It Rain', tags: 'money cash rich business payday', url: 'https://media.giphy.com/media/LCdPNT81vlv3y/giphy.gif', preview: 'https://media.giphy.com/media/LCdPNT81vlv3y/200w.gif' },
    { id: 'g-goal', title: 'Goal!', tags: 'goal football sports soccer win', url: 'https://media.giphy.com/media/3oEjHGr1Fhz0kyv8Ig/giphy.gif', preview: 'https://media.giphy.com/media/3oEjHGr1Fhz0kyv8Ig/200w.gif' },
    { id: 'g-wink', title: 'Wink', tags: 'wink flirt love cute smooth', url: 'https://media.giphy.com/media/3o7TKWineS040erh7i/giphy.gif', preview: 'https://media.giphy.com/media/3o7TKWineS040erh7i/200w.gif' },
    { id: 'g-cry', title: 'Crying Laughing', tags: 'cry tears sad funny emotional', url: 'https://media.giphy.com/media/d2lcHJTG5Tscg/giphy.gif', preview: 'https://media.giphy.com/media/d2lcHJTG5Tscg/200w.gif' },
    { id: 'g-typing', title: 'Typing Fast', tags: 'typing work tech coding computer', url: 'https://media.giphy.com/media/13HgwGsXF0aiGY/giphy.gif', preview: 'https://media.giphy.com/media/13HgwGsXF0aiGY/200w.gif' },
    { id: 'g-party', title: 'Celebration', tags: 'party congrats birthday celebration confetti', url: 'https://media.giphy.com/media/26tOZ42Mg6pbTUPHW/giphy.gif', preview: 'https://media.giphy.com/media/26tOZ42Mg6pbTUPHW/200w.gif' },
    { id: 'g-nod', title: 'Respect', tags: 'nod agree yes respect cool', url: 'https://media.giphy.com/media/NEvPzZ8bd1V4Y/giphy.gif', preview: 'https://media.giphy.com/media/NEvPzZ8bd1V4Y/200w.gif' },
    { id: 'g-gaming', title: 'GG', tags: 'gaming gg controller play win', url: 'https://media.giphy.com/media/3o85xnoIXebk3xYx4Q/giphy.gif', preview: 'https://media.giphy.com/media/3o85xnoIXebk3xYx4Q/200w.gif' },
    { id: 'g-hug', title: 'Big Hug', tags: 'hug love comfort friends care', url: 'https://media.giphy.com/media/ZBQhoZC0nqknSviPqT/giphy.gif', preview: 'https://media.giphy.com/media/ZBQhoZC0nqknSviPqT/200w.gif' },
    { id: 'g-facepalm', title: 'Facepalm', tags: 'facepalm smh no why funny', url: 'https://media.giphy.com/media/3oEjI67Egb8G9jqs3m/giphy.gif', preview: 'https://media.giphy.com/media/3oEjI67Egb8G9jqs3m/200w.gif' },
    { id: 'g-wave', title: 'Hello!', tags: 'hello hi wave welcome gm', url: 'https://media.giphy.com/media/Cmr1OMJ2FN0B2/giphy.gif', preview: 'https://media.giphy.com/media/Cmr1OMJ2FN0B2/200w.gif' },
    { id: 'g-cool', title: 'Sunglasses', tags: 'cool swag deal with it vibe', url: 'https://media.giphy.com/media/1jnyRP4DorCh2/giphy.gif', preview: 'https://media.giphy.com/media/1jnyRP4DorCh2/200w.gif' },
  ];

  const fetchExternalGifs = async (q) => {
    const tenorKey = process.env.TENOR_API_KEY;
    const giphyKey = process.env.GIPHY_API_KEY || 'dc6zaTOxFJmzC';
    if (tenorKey) {
      try {
        const endpoint = q
          ? `https://tenor.googleapis.com/v2/search?q=${encodeURIComponent(q)}&key=${encodeURIComponent(tenorKey)}&limit=24&media_filter=gif,tinygif`
          : `https://tenor.googleapis.com/v2/featured?key=${encodeURIComponent(tenorKey)}&limit=24&media_filter=gif,tinygif`;
        const resp = await fetch(endpoint, { signal: AbortSignal.timeout(4500) });
        if (resp.ok) {
          const json = await resp.json();
          const items = (json.results || []).map((r) => ({
            id: String(r.id),
            title: r.content_description || 'GIF',
            url: r.media_formats?.gif?.url || r.media_formats?.tinygif?.url || '',
            preview: r.media_formats?.tinygif?.url || r.media_formats?.gif?.url || '',
          })).filter((x) => x.url);
          if (items.length > 0) return items;
        }
      } catch {
        // fall through to Giphy/Reddit
      }
    }
    if (giphyKey) {
      try {
        const endpoint = q
          ? `https://api.giphy.com/v1/gifs/search?q=${encodeURIComponent(q)}&api_key=${encodeURIComponent(giphyKey)}&limit=24&rating=pg-13`
          : `https://api.giphy.com/v1/gifs/trending?api_key=${encodeURIComponent(giphyKey)}&limit=24&rating=pg-13`;
        const resp = await fetch(endpoint, { signal: AbortSignal.timeout(4500) });
        if (resp.ok) {
          const json = await resp.json();
          const items = (json.data || []).map((g) => ({
            id: String(g.id),
            title: g.title || 'GIF',
            url: g.images?.downsized_medium?.url || g.images?.original?.url || '',
            preview: g.images?.fixed_width_small?.url || g.images?.fixed_width?.url || '',
          })).filter((x) => x.url);
          if (items.length > 0) return items;
        }
      } catch {
        // fall through to Reddit public JSON
      }
    }
    try {
      const redditUrl = q
        ? `https://www.reddit.com/r/gifs+reactiongifs/search.json?q=${encodeURIComponent(q)}&restrict_sr=1&limit=24&sort=relevance`
        : 'https://www.reddit.com/r/reactiongifs/hot.json?limit=24';
      const resp = await fetch(redditUrl, {
        headers: { 'User-Agent': 'BooSocialApp/1.0' },
        signal: AbortSignal.timeout(4500),
      });
      if (resp.ok) {
        const json = await resp.json();
        const children = json?.data?.children || [];
        const items = [];
        for (const c of children) {
          const d = c?.data;
          if (!d || d.over_18) continue;
          let url = String(d.url || '');
          if (url.endsWith('.gifv')) url = url.replace(/\.gifv$/, '.gif');
          if (!url.endsWith('.gif') && !url.includes('i.giphy.com') && !url.includes('media.giphy.com')) {
            const imgSrc = d.preview?.images?.[0]?.variants?.gif?.source?.url;
            if (imgSrc) url = imgSrc.replace(/&amp;/g, '&');
          }
          if (url && (url.endsWith('.gif') || url.includes('giphy.com'))) {
            items.push({
              id: String(d.id),
              title: String(d.title || 'GIF').slice(0, 60),
              url,
              preview: url,
            });
          }
        }
        if (items.length > 0) return items.slice(0, 24);
      }
    } catch {
      // fall through to Wikimedia Commons public GIF search
    }
    if (q) {
      try {
        const wikiUrl = `https://commons.wikimedia.org/w/api.php?action=query&generator=search&gsrsearch=${encodeURIComponent(`${q} filetype:bitmap gif`)}&gsrnamespace=6&gsrlimit=18&prop=imageinfo&iiprop=url|mime&iiurlwidth=320&format=json`;
        const resp = await fetch(wikiUrl, {
          headers: { 'User-Agent': 'BooSocialApp/1.0 (+https://boo.ng)' },
          signal: AbortSignal.timeout(4500),
        });
        if (resp.ok) {
          const json = await resp.json();
          const pages = Object.values(json?.query?.pages || {});
          const items = pages
            .map((p) => {
              const info = p?.imageinfo?.[0];
              if (!info || info.mime !== 'image/gif' || !info.url) return null;
              return {
                id: `wm_${p.pageid}`,
                title: String(p.title || 'GIF').replace(/^File:/i, '').replace(/\.gif$/i, '').slice(0, 60),
                url: info.url,
                preview: info.thumburl || info.url,
              };
            })
            .filter(Boolean);
          if (items.length > 0) return items;
        }
      } catch {
        // fall through to curated
      }
    }
    const cleanQ = String(q || '').trim().toLowerCase();
    if (!cleanQ) return CURATED_GIFS;
    const filtered = CURATED_GIFS.filter(
      (g) => g.title.toLowerCase().includes(cleanQ) || g.tags.toLowerCase().includes(cleanQ)
    );
    return filtered;
  };

  app.get('/api/gifs/trending', requireAuth, async (_req, res) => {
    try {
      const gifs = await fetchExternalGifs('');
      res.json({ gifs });
    } catch {
      res.json({ gifs: CURATED_GIFS });
    }
  });

  app.get('/api/gifs/search', requireAuth, async (req, res) => {
    const q = String(req.query.q || '').trim();
    try {
      const gifs = await fetchExternalGifs(q);
      res.json({ gifs });
    } catch {
      res.json({ gifs: CURATED_GIFS });
    }
  });

  // ---------------------------------------------------------------------------
  // 12. RICH PROFILE SHARE PREVIEWS (/u/:username & /api/og/profile/:username/image)
  // ---------------------------------------------------------------------------
  const computeProfilePreviewVersion = (user) =>
    computePreviewVersion(
      'profile',
      user?.username || '',
      user?.avatar_url ? `${user.avatar_url.length}:${user.avatar_url.slice(0, 64)}` : ''
    );

  app.get('/api/og/profile/:username/image', async (req, res) => {
    const uname = String(req.params.username || '').replace(/[^a-zA-Z0-9_.-]/g, '');
    const user = uname
      ? await db.get(
          'SELECT display_alias, username, avatar_url FROM users WHERE LOWER(username) = LOWER(?)',
          uname
        )
      : null;

    if (!user) {
      return res.status(404).end();
    }

    const version = computeProfilePreviewVersion(user);
    const etag = `W/"profile-${user.username}-${version}"`;
    const cacheHeader = req.query.v
      ? 'public, max-age=86400, immutable'
      : 'public, max-age=300, stale-while-revalidate=3600';

    if (req.headers['if-none-match'] === etag) {
      res.setHeader('ETag', etag);
      res.setHeader('Cache-Control', cacheHeader);
      return res.status(304).end();
    }

    res.setHeader('ETag', etag);
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Content-Security-Policy', "default-src 'none'; sandbox");

    const av = String(user.avatar_url || '').trim();
    if (av.startsWith('data:image/')) {
      const match = /^data:(image\/[a-z0-9+.-]+);base64,(.+)$/i.exec(av);
      if (match && isSafeMediaMime(match[1])) {
        res.setHeader('Content-Type', match[1].toLowerCase());
        res.setHeader('Cache-Control', cacheHeader);
        return res.send(Buffer.from(match[2], 'base64'));
      }
    }
    if (av.startsWith('http://') || av.startsWith('https://')) {
      const urlCheck = validateSafeBrowserUrl(av);
      if (urlCheck.ok) {
        return res.redirect(302, urlCheck.normalized);
      }
    }

    const initials = (user.display_alias || user.username || 'B').slice(0, 2);
    const png = generateBrandedFallbackPng({ width: 512, height: 512, initials, mode: 'monogram' });
    res.setHeader('Content-Type', 'image/png');
    res.setHeader('Cache-Control', cacheHeader);
    return res.send(png);
  });

  app.get('/u/:username', async (req, res) => {
    const uname = String(req.params.username || '').replace(/[^a-zA-Z0-9_.-]/g, '');
    const origin = getPublicOrigin(req);
    const webUrl = `${origin}/?profile=${encodeURIComponent(uname)}`;
    const user = uname
      ? await db.get(
          'SELECT id, display_alias, username, bio, city, avatar_url, kyc_status, org_verified FROM users WHERE LOWER(username) = LOWER(?)',
          uname
        )
      : null;

    if (!user) {
      return res.redirect(302, origin);
    }

    const version = computeProfilePreviewVersion(user);
    const title = `${user.display_alias} (@${user.username}) on Boo`;
    const locPart = (user.city || '').trim();
    const desc = (user.bio || '').trim() || (locPart ? `${user.display_alias} · ${locPart} on Boo` : `${user.display_alias} on Boo`);
    const ogImageUrl = `${origin}/api/og/profile/${encodeURIComponent(user.username)}/image?v=${encodeURIComponent(version)}`;
    const androidIntentUrl = `intent://u/${encodeURIComponent(user.username)}#Intent;scheme=boo;package=ng.boo.app;S.browser_fallback_url=${encodeURIComponent(webUrl)};end`;

    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.setHeader('Cache-Control', 'public, max-age=300, stale-while-revalidate=3600');
    return res.send(
      renderOgPageHtml({
        title,
        description: desc,
        canonicalUrl: `${origin}/u/${user.username}`,
        imageUrl: ogImageUrl,
        imageWidth: 512,
        imageHeight: 512,
        imageAlt: title,
        ogType: 'profile',
        twitterCard: 'summary',
        webUrl,
        androidIntentUrl,
        headingText: `Opening ${user.display_alias} (@${user.username})…`,
        buttonLabel: 'Open in Boo',
      })
    );
  });

  app.get('/api/link-preview', requireAuth, sensitiveLimiter, async (req, res) => {
    const rawUrl = String(req.query?.url || '').trim();
    if (!rawUrl || rawUrl.length > 2000) {
      return res.json({ preview: null });
    }
    const check = await validateOutboundUrl(rawUrl, { isProd, allowLocalhostInTest: false, resolveDns: true });
    if (!check.ok) {
      return res.json({ preview: null });
    }
    try {
      const preview = await fetchExternalLinkPreview(check.normalized);
      return res.json({ preview: preview || null });
    } catch {
      return res.json({ preview: null });
    }
  });

  app.get('/api/link-reader', requireAuth, sensitiveLimiter, async (req, res) => {
    const rawUrl = String(req.query?.url || '').trim();
    if (!rawUrl || rawUrl.length > 2000) {
      return res.json({ article: null });
    }
    const check = await validateOutboundUrl(rawUrl, { isProd, allowLocalhostInTest: false, resolveDns: true });
    if (!check.ok) {
      return res.json({ article: null });
    }
    try {
      const article = await fetchReaderArticle(check.normalized);
      return res.json({ article: article || null });
    } catch {
      return res.json({ article: null });
    }
  });

  registerCommunityGroupRoutes(app, db, requireAuth, { createNotification, hydratePosts, isProd });
}

