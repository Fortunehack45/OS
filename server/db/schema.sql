PRAGMA foreign_keys = ON;

-- 1. Users & Verified Profiles (Pseudonymous public alias, @username, transparency counters)
CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  email TEXT UNIQUE NOT NULL,
  phone TEXT UNIQUE,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL CHECK(role IN ('provider', 'client', 'admin')),
  sex TEXT NOT NULL DEFAULT 'female' CHECK(sex IN ('male', 'female')),
  display_alias TEXT NOT NULL,
  username TEXT UNIQUE NOT NULL,
  username_change_count INTEGER NOT NULL DEFAULT 0,
  city TEXT NOT NULL DEFAULT 'Lagos',
  precise_location TEXT NOT NULL DEFAULT 'Victoria Island, Eti-Osa, Lagos',
  bio TEXT NOT NULL DEFAULT '',
  interests TEXT NOT NULL DEFAULT '[]',
  website_url TEXT NOT NULL DEFAULT '',
  profile_links TEXT NOT NULL DEFAULT '[]',
  avatar_shape TEXT NOT NULL DEFAULT 'auto',
  avatar_url TEXT NOT NULL DEFAULT '',
  banner_url TEXT NOT NULL DEFAULT '',
  show_location_on_posts INTEGER NOT NULL DEFAULT 1,
  show_subscriptions_public INTEGER NOT NULL DEFAULT 1,
  show_subscribers_public INTEGER NOT NULL DEFAULT 1,
  show_subscribing_public INTEGER NOT NULL DEFAULT 1,
  subscription_price_ngn INTEGER NOT NULL DEFAULT 5000,
  dob TEXT NOT NULL,
  kyc_status TEXT NOT NULL DEFAULT 'UNVERIFIED' CHECK(kyc_status IN ('UNVERIFIED', 'PENDING', 'VERIFIED', 'REJECTED')),
  safe_pin_hash TEXT,
  duress_pin_hash TEXT,
  last_active_at TEXT,
  is_organization INTEGER NOT NULL DEFAULT 0,
  org_verified INTEGER NOT NULL DEFAULT 0,
  org_name TEXT NOT NULL DEFAULT '',
  org_registration_number TEXT NOT NULL DEFAULT '',
  org_status TEXT NOT NULL DEFAULT 'NONE',
  verified_at TEXT,
  allow_tags INTEGER NOT NULL DEFAULT 1,
  message_privacy TEXT NOT NULL DEFAULT 'everyone',
  is_ai_agent INTEGER NOT NULL DEFAULT 0,
  subscriptions_enabled INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);

-- 1b. Username Change Audit Log (Anti-impersonation transparency)
CREATE TABLE IF NOT EXISTS username_history (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  old_username TEXT NOT NULL,
  new_username TEXT NOT NULL,
  changed_at TEXT NOT NULL
);

-- 2. Social Subscriptions (Paid Monthly Subscriptions)
CREATE TABLE IF NOT EXISTS subscriptions (
  subscriber_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  target_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  amount_paid_ngn INTEGER NOT NULL DEFAULT 0,
  expires_at TEXT,
  created_at TEXT NOT NULL,
  PRIMARY KEY (subscriber_id, target_user_id)
);

-- 2b. Free Follows (Members & Creators)
CREATE TABLE IF NOT EXISTS follows (
  follower_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  target_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at TEXT NOT NULL,
  PRIMARY KEY (follower_id, target_user_id)
);

-- 2c. Organization Affiliations (Verified Organizations -> Verified Accounts)
CREATE TABLE IF NOT EXISTS organization_affiliations (
  org_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  affiliate_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role_label TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  PRIMARY KEY (org_user_id, affiliate_user_id)
);

-- 3. Social Posts, Reposts & Collabs
CREATE TABLE IF NOT EXISTS posts (
  id TEXT PRIMARY KEY,
  author_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  content TEXT NOT NULL,
  media_url TEXT NOT NULL DEFAULT '',
  media_items TEXT NOT NULL DEFAULT '[]',
  media_layout TEXT NOT NULL DEFAULT 'grid',
  post_type TEXT NOT NULL DEFAULT 'POST' CHECK(post_type IN ('POST', 'REPOST', 'COLLAB')),
  original_post_id TEXT REFERENCES posts(id) ON DELETE CASCADE,
  quoted_post_id TEXT REFERENCES posts(id) ON DELETE SET NULL,
  original_comment_id TEXT,
  quoted_comment_id TEXT,
  collab_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  collab_user_ids_json TEXT NOT NULL DEFAULT '[]',
  location_tag TEXT NOT NULL DEFAULT '',
  subscribers_only INTEGER NOT NULL DEFAULT 0,
  is_ai_generated INTEGER NOT NULL DEFAULT 0,
  paid_partnership INTEGER NOT NULL DEFAULT 0,
  reply_policy TEXT NOT NULL DEFAULT 'everyone',
  media_sensitivity TEXT NOT NULL DEFAULT '',
  views_count INTEGER NOT NULL DEFAULT 0,
  detail_expands INTEGER NOT NULL DEFAULT 0,
  profile_visits INTEGER NOT NULL DEFAULT 0,
  is_deleted INTEGER NOT NULL DEFAULT 0,
  deleted_at TEXT DEFAULT '',
  edited_at TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS post_likes (
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  post_id TEXT NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
  created_at TEXT NOT NULL,
  PRIMARY KEY (user_id, post_id)
);

-- 3b. Infinite-Depth Nested Comments & Replies
CREATE TABLE IF NOT EXISTS post_comments (
  id TEXT PRIMARY KEY,
  post_id TEXT NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
  parent_comment_id TEXT REFERENCES post_comments(id) ON DELETE CASCADE,
  author_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  content TEXT NOT NULL,
  views_count INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS comment_likes (
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  comment_id TEXT NOT NULL REFERENCES post_comments(id) ON DELETE CASCADE,
  created_at TEXT NOT NULL,
  PRIMARY KEY (user_id, comment_id)
);

CREATE TABLE IF NOT EXISTS comment_bookmarks (
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  comment_id TEXT NOT NULL REFERENCES post_comments(id) ON DELETE CASCADE,
  created_at TEXT NOT NULL,
  PRIMARY KEY (user_id, comment_id)
);

-- 3c. Post User Tags, Hashtags & Private Saved Bookmarks
CREATE TABLE IF NOT EXISTS post_tags (
  post_id TEXT NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
  tagged_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at TEXT NOT NULL,
  PRIMARY KEY (post_id, tagged_user_id)
);

CREATE TABLE IF NOT EXISTS post_hashtags (
  post_id TEXT NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
  tag TEXT NOT NULL,
  created_at TEXT NOT NULL,
  PRIMARY KEY (post_id, tag)
);

CREATE TABLE IF NOT EXISTS post_bookmarks (
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  post_id TEXT NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
  created_at TEXT NOT NULL,
  PRIMARY KEY (user_id, post_id)
);

-- 4. Direct Messages (text, images, videos, voice notes, edit & delete)
CREATE TABLE IF NOT EXISTS messages (
  id TEXT PRIMARY KEY,
  sender_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  recipient_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  body TEXT NOT NULL DEFAULT '',
  media_type TEXT NOT NULL DEFAULT 'text' CHECK(media_type IN ('text', 'image', 'video', 'voice', 'payment', 'shared_post')),
  media_data TEXT NOT NULL DEFAULT '',
  duration_sec INTEGER,
  reply_to_id TEXT,
  edited_at TEXT,
  is_read INTEGER NOT NULL DEFAULT 0,
  deleted_for_everyone INTEGER NOT NULL DEFAULT 0,
  hidden_for_users TEXT NOT NULL DEFAULT '[]',
  created_at TEXT NOT NULL
);

-- 5. In-App Notifications
CREATE TABLE IF NOT EXISTS notifications (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  actor_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  type TEXT NOT NULL CHECK(type IN ('FOLLOW', 'SUBSCRIBE', 'LIKE', 'REPOST', 'COLLAB', 'TAG', 'COMMENT', 'REPLY', 'MESSAGE', 'APPOINTMENT', 'SAFETY', 'POST')),
  title TEXT NOT NULL,
  body TEXT NOT NULL,
  target_id TEXT,
  is_read INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);

-- 6. Identity & Age Verification (NDPA 2023 privacy-minimized: no plaintext ID numbers)
CREATE TABLE IF NOT EXISTS kyc_submissions (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  document_type TEXT NOT NULL CHECK(document_type IN ('NIN', 'DRIVERS_LICENSE', 'INTL_PASSPORT', 'VOTERS_CARD')),
  document_hash TEXT NOT NULL,
  document_last4 TEXT NOT NULL,
  selfie_liveness_token TEXT NOT NULL,
  consent_ndpa_at TEXT NOT NULL,
  provider_ref TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'PENDING' CHECK(status IN ('PENDING', 'VERIFIED', 'REJECTED')),
  rejection_reason TEXT,
  submitted_at TEXT NOT NULL,
  reviewed_at TEXT
);

-- 7. Trusted Emergency Contacts (up to 5 per user)
CREATE TABLE IF NOT EXISTS trusted_contacts (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  relationship TEXT NOT NULL,
  phone TEXT NOT NULL,
  channel_sms INTEGER NOT NULL DEFAULT 1,
  channel_whatsapp INTEGER NOT NULL DEFAULT 1,
  is_primary INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);

-- 8. Appointments with Check-In / Check-Out & Live Share Token
CREATE TABLE IF NOT EXISTS appointments (
  id TEXT PRIMARY KEY,
  provider_id TEXT NOT NULL REFERENCES users(id),
  client_id TEXT NOT NULL REFERENCES users(id),
  scheduled_start TEXT NOT NULL,
  duration_minutes INTEGER NOT NULL DEFAULT 60,
  area TEXT NOT NULL,
  venue_note TEXT NOT NULL DEFAULT '',
  checkin_interval_minutes INTEGER NOT NULL DEFAULT 30,
  status TEXT NOT NULL DEFAULT 'REQUESTED' CHECK(status IN ('REQUESTED', 'CONFIRMED', 'CHECKED_IN', 'OVERDUE', 'COMPLETED', 'CANCELLED', 'SOS_ACTIVE')),
  share_token TEXT UNIQUE,
  checked_in_at TEXT,
  last_safe_ping_at TEXT,
  next_checkin_due_at TEXT,
  checked_out_at TEXT,
  created_at TEXT NOT NULL
);

-- 9. Live GPS Location Pings during Active Appointments / SOS
CREATE TABLE IF NOT EXISTS location_pings (
  id TEXT PRIMARY KEY,
  appointment_id TEXT NOT NULL REFERENCES appointments(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(id),
  lat REAL NOT NULL,
  lng REAL NOT NULL,
  accuracy_m REAL,
  battery_pct INTEGER,
  source TEXT NOT NULL DEFAULT 'GPS' CHECK(source IN ('GPS', 'SIMULATED', 'SOS')),
  recorded_at TEXT NOT NULL
);

-- 10. Emergency SOS Alerts
CREATE TABLE IF NOT EXISTS sos_alerts (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id),
  appointment_id TEXT REFERENCES appointments(id),
  trigger_type TEXT NOT NULL CHECK(trigger_type IN ('MANUAL_PANIC', 'SILENT_DURESS', 'MISSED_CHECKIN')),
  status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK(status IN ('ACTIVE', 'RESOLVED', 'FALSE_ALARM')),
  lat REAL,
  lng REAL,
  message TEXT NOT NULL DEFAULT '',
  triggered_at TEXT NOT NULL,
  resolved_at TEXT
);

-- 11. SMS / WhatsApp Notification Dispatch Audit Log
CREATE TABLE IF NOT EXISTS notification_logs (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id),
  sos_alert_id TEXT REFERENCES sos_alerts(id),
  appointment_id TEXT REFERENCES appointments(id),
  contact_name TEXT NOT NULL,
  contact_phone TEXT NOT NULL,
  channel TEXT NOT NULL CHECK(channel IN ('SMS', 'WHATSAPP')),
  provider TEXT NOT NULL DEFAULT 'TERMII_SANDBOX',
  payload TEXT NOT NULL,
  delivery_status TEXT NOT NULL DEFAULT 'DELIVERED_SANDBOX',
  sent_at TEXT NOT NULL
);

-- 12. Phase 2 Ready: Confidential Sexual-Health Verification (Zero raw lab results stored)
CREATE TABLE IF NOT EXISTS accredited_labs (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  city TEXT NOT NULL,
  accreditation_code TEXT UNIQUE NOT NULL,
  is_active INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS health_passes (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  lab_id TEXT NOT NULL REFERENCES accredited_labs(id),
  pass_token TEXT UNIQUE NOT NULL,
  status TEXT NOT NULL CHECK(status IN ('VALID', 'EXPIRED', 'REVOKED')),
  screened_at TEXT NOT NULL,
  expires_at TEXT NOT NULL
);

-- 13. Wallet (NGN Available Balance, Pending Escrow, Deposits & Withdrawals)
CREATE TABLE IF NOT EXISTS wallets (
  user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  available_balance_ngn INTEGER NOT NULL DEFAULT 0,
  pending_balance_ngn INTEGER NOT NULL DEFAULT 0,
  bank_name TEXT NOT NULL DEFAULT '',
  account_last4 TEXT NOT NULL DEFAULT '',
  account_name TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS wallet_transactions (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  type TEXT NOT NULL CHECK(type IN ('DEPOSIT', 'WITHDRAWAL', 'ESCROW_HOLD', 'ESCROW_RELEASE', 'ESCROW_REFUND', 'TRANSFER_IN', 'TRANSFER_OUT')),
  amount_ngn INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'COMPLETED' CHECK(status IN ('COMPLETED', 'PENDING', 'FAILED')),
  reference TEXT UNIQUE NOT NULL,
  description TEXT NOT NULL,
  channel TEXT NOT NULL,
  created_at TEXT NOT NULL
);

-- 13b. Anti-Scam Two-Sided Escrow Payments (Held -> Delivered -> Released / Disputed / Refunded)
CREATE TABLE IF NOT EXISTS escrow_payments (
  id TEXT PRIMARY KEY,
  reference TEXT UNIQUE NOT NULL,
  payer_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  recipient_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  amount_ngn INTEGER NOT NULL,
  note TEXT NOT NULL DEFAULT '',
  message_id TEXT REFERENCES messages(id) ON DELETE SET NULL,
  status TEXT NOT NULL DEFAULT 'HELD' CHECK(status IN ('HELD', 'DELIVERED', 'RELEASED', 'DISPUTED', 'REFUNDED')),
  dispute_reason TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  delivered_at TEXT,
  released_at TEXT,
  disputed_at TEXT,
  resolved_at TEXT
);

-- 14. Safety Moderation: Blocks & Reports
CREATE TABLE IF NOT EXISTS user_blocks (
  blocker_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  blocked_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at TEXT NOT NULL,
  PRIMARY KEY (blocker_id, blocked_id)
);

CREATE TABLE IF NOT EXISTS user_reports (
  id TEXT PRIMARY KEY,
  reporter_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  reported_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  reason TEXT NOT NULL,
  details TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS post_notification_prefs (
  id TEXT PRIMARY KEY,
  subscriber_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  target_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  mode TEXT NOT NULL DEFAULT 'off' CHECK (mode IN ('off', 'all_posts', 'posts_and_replies')),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(subscriber_id, target_user_id)
);

CREATE INDEX IF NOT EXISTS idx_post_notif_prefs_target ON post_notification_prefs(target_user_id, mode);
CREATE INDEX IF NOT EXISTS idx_users_username ON users(username);
CREATE INDEX IF NOT EXISTS idx_posts_author ON posts(author_id, created_at);
CREATE INDEX IF NOT EXISTS idx_posts_collab ON posts(collab_user_id);
CREATE INDEX IF NOT EXISTS idx_comments_post ON post_comments(post_id, parent_comment_id, created_at);
CREATE INDEX IF NOT EXISTS idx_messages_pair ON messages(sender_id, recipient_id, created_at);
CREATE INDEX IF NOT EXISTS idx_notifications_user ON notifications(user_id, created_at);
CREATE INDEX IF NOT EXISTS idx_wallet_tx_user ON wallet_transactions(user_id, created_at);
CREATE INDEX IF NOT EXISTS idx_appointments_provider ON appointments(provider_id);
CREATE INDEX IF NOT EXISTS idx_appointments_client ON appointments(client_id);
CREATE INDEX IF NOT EXISTS idx_appointments_share_token ON appointments(share_token);
CREATE INDEX IF NOT EXISTS idx_location_pings_appt ON location_pings(appointment_id, recorded_at);
CREATE INDEX IF NOT EXISTS idx_sos_user_status ON sos_alerts(user_id, status);
CREATE INDEX IF NOT EXISTS idx_contacts_user ON trusted_contacts(user_id);

CREATE TABLE IF NOT EXISTS polls (
  post_id TEXT PRIMARY KEY REFERENCES posts(id) ON DELETE CASCADE,
  options_json TEXT NOT NULL,
  ends_at TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS poll_votes (
  post_id TEXT NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  option_id TEXT NOT NULL,
  created_at TEXT NOT NULL,
  PRIMARY KEY (post_id, user_id)
);

CREATE TABLE IF NOT EXISTS comment_polls (
  comment_id TEXT PRIMARY KEY REFERENCES post_comments(id) ON DELETE CASCADE,
  options_json TEXT NOT NULL,
  ends_at TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS comment_poll_votes (
  comment_id TEXT NOT NULL REFERENCES post_comments(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  option_id TEXT NOT NULL,
  created_at TEXT NOT NULL,
  PRIMARY KEY (comment_id, user_id)
);

CREATE TABLE IF NOT EXISTS post_views (
  post_id TEXT NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at TEXT NOT NULL,
  PRIMARY KEY (post_id, user_id)
);

CREATE TABLE IF NOT EXISTS dm_thread_settings (
  thread_key TEXT PRIMARY KEY,
  disappearing_seconds INTEGER NOT NULL DEFAULT 0,
  block_screenshots INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS communities (
  id TEXT PRIMARY KEY,
  slug TEXT UNIQUE NOT NULL,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  avatar_url TEXT NOT NULL DEFAULT '',
  banner_url TEXT NOT NULL DEFAULT '',
  creator_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  join_mode TEXT NOT NULL DEFAULT 'open',
  rules_json TEXT NOT NULL DEFAULT '[]',
  member_count INTEGER NOT NULL DEFAULT 1,
  is_disabled INTEGER NOT NULL DEFAULT 0,
  only_mods_post INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS community_members (
  community_id TEXT NOT NULL REFERENCES communities(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role TEXT NOT NULL DEFAULT 'member',
  status TEXT NOT NULL DEFAULT 'active',
  created_at TEXT NOT NULL,
  PRIMARY KEY (community_id, user_id)
);

CREATE TABLE IF NOT EXISTS group_chats (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  avatar_url TEXT NOT NULL DEFAULT '',
  creator_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  invite_code TEXT UNIQUE NOT NULL,
  invite_enabled INTEGER NOT NULL DEFAULT 1,
  disappearing_seconds INTEGER NOT NULL DEFAULT 0,
  block_screenshots INTEGER NOT NULL DEFAULT 0,
  rules_json TEXT NOT NULL DEFAULT '[]',
  only_admins_send INTEGER NOT NULL DEFAULT 0,
  only_admins_pin INTEGER NOT NULL DEFAULT 0,
  allow_member_invites INTEGER NOT NULL DEFAULT 1,
  is_disabled INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS group_chat_members (
  group_id TEXT NOT NULL REFERENCES group_chats(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role TEXT NOT NULL DEFAULT 'member',
  muted INTEGER NOT NULL DEFAULT 0,
  joined_at TEXT NOT NULL,
  PRIMARY KEY (group_id, user_id)
);

CREATE TABLE IF NOT EXISTS group_chat_messages (
  id TEXT PRIMARY KEY,
  group_id TEXT NOT NULL REFERENCES group_chats(id) ON DELETE CASCADE,
  sender_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  content TEXT NOT NULL DEFAULT '',
  media_url TEXT NOT NULL DEFAULT '',
  media_type TEXT NOT NULL DEFAULT '',
  reply_to_id TEXT,
  is_pinned INTEGER NOT NULL DEFAULT 0,
  pinned_at TEXT,
  pinned_by TEXT,
  expires_at TEXT,
  edited_at TEXT,
  poll_json TEXT,
  deleted_for_everyone INTEGER NOT NULL DEFAULT 0,
  hidden_for_users TEXT NOT NULL DEFAULT '[]',
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS group_chat_message_reads (
  group_id TEXT NOT NULL REFERENCES group_chats(id) ON DELETE CASCADE,
  message_id TEXT NOT NULL REFERENCES group_chat_messages(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  seen_at TEXT NOT NULL,
  PRIMARY KEY (message_id, user_id)
);
CREATE INDEX IF NOT EXISTS idx_group_msg_reads_msg ON group_chat_message_reads(message_id);
CREATE INDEX IF NOT EXISTS idx_group_msg_reads_group ON group_chat_message_reads(group_id);

CREATE TABLE IF NOT EXISTS custom_emojis (
  id TEXT PRIMARY KEY,
  shortcode TEXT UNIQUE NOT NULL,
  image_url TEXT NOT NULL,
  is_animated INTEGER NOT NULL DEFAULT 0,
  creator_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  community_id TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_custom_emojis_creator_created ON custom_emojis(creator_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_custom_emojis_community_created ON custom_emojis(community_id, created_at DESC);
CREATE UNIQUE INDEX IF NOT EXISTS idx_custom_emojis_shortcode_lower ON custom_emojis(LOWER(shortcode));

CREATE INDEX IF NOT EXISTS idx_community_members_user ON community_members(user_id, status);
CREATE INDEX IF NOT EXISTS idx_group_chat_members_user ON group_chat_members(user_id);
CREATE INDEX IF NOT EXISTS idx_group_chat_messages_group_created ON group_chat_messages(group_id, created_at);
CREATE INDEX IF NOT EXISTS idx_notifications_user_type_target ON notifications(user_id, type, target_id, created_at);


-- Boo Control Plane Tables
CREATE TABLE IF NOT EXISTS control_configs (
  id TEXT PRIMARY KEY,
  config_key TEXT NOT NULL DEFAULT 'global',
  environment TEXT NOT NULL DEFAULT 'production',
  platform TEXT NOT NULL DEFAULT 'all',
  draft_json TEXT NOT NULL,
  published_json TEXT NOT NULL,
  published_revision INTEGER NOT NULL DEFAULT 1,
  status TEXT NOT NULL DEFAULT 'published',
  updated_by TEXT,
  updated_at TEXT NOT NULL,
  published_at TEXT,
  UNIQUE(config_key, environment, platform)
);

CREATE TABLE IF NOT EXISTS control_config_revisions (
  id TEXT PRIMARY KEY,
  config_id TEXT NOT NULL REFERENCES control_configs(id) ON DELETE CASCADE,
  revision INTEGER NOT NULL,
  config_json TEXT NOT NULL,
  change_summary TEXT NOT NULL DEFAULT '',
  created_by TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS feature_flags (
  id TEXT PRIMARY KEY,
  flag_key TEXT UNIQUE NOT NULL,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  value_type TEXT NOT NULL DEFAULT 'boolean',
  default_value_json TEXT NOT NULL DEFAULT 'false',
  enabled INTEGER NOT NULL DEFAULT 0,
  kill_switch INTEGER NOT NULL DEFAULT 0,
  rollout_percentage INTEGER NOT NULL DEFAULT 100,
  targeting_json TEXT NOT NULL DEFAULT '{}',
  start_at TEXT,
  expires_at TEXT,
  updated_by TEXT,
  updated_at TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS user_segments (
  id TEXT PRIMARY KEY,
  segment_key TEXT UNIQUE NOT NULL,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  rules_json TEXT NOT NULL DEFAULT '{}',
  created_by TEXT,
  updated_at TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ui_screens (
  id TEXT PRIMARY KEY,
  screen_key TEXT UNIQUE NOT NULL,
  title TEXT NOT NULL DEFAULT '',
  draft_components_json TEXT NOT NULL DEFAULT '[]',
  published_components_json TEXT NOT NULL DEFAULT '[]',
  published_revision INTEGER NOT NULL DEFAULT 1,
  updated_by TEXT,
  updated_at TEXT NOT NULL,
  published_at TEXT
);

CREATE TABLE IF NOT EXISTS ui_screen_revisions (
  id TEXT PRIMARY KEY,
  screen_id TEXT NOT NULL REFERENCES ui_screens(id) ON DELETE CASCADE,
  revision INTEGER NOT NULL,
  components_json TEXT NOT NULL,
  created_by TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS control_scheduled_releases (
  id TEXT PRIMARY KEY,
  resource_type TEXT NOT NULL,
  resource_id TEXT NOT NULL,
  payload_json TEXT NOT NULL,
  publish_at TEXT NOT NULL,
  expires_at TEXT,
  status TEXT NOT NULL DEFAULT 'scheduled',
  created_by TEXT,
  created_at TEXT NOT NULL,
  executed_at TEXT
);

CREATE TABLE IF NOT EXISTS control_experiments (
  id TEXT PRIMARY KEY,
  experiment_key TEXT UNIQUE NOT NULL,
  name TEXT NOT NULL,
  flag_key TEXT NOT NULL,
  variations_json TEXT NOT NULL DEFAULT '[]',
  status TEXT NOT NULL DEFAULT 'draft',
  start_at TEXT,
  end_at TEXT,
  exposures_json TEXT NOT NULL DEFAULT '{}',
  created_by TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS control_audit_logs (
  id TEXT PRIMARY KEY,
  actor_id TEXT,
  actor_email TEXT NOT NULL DEFAULT '',
  action TEXT NOT NULL,
  resource_type TEXT NOT NULL,
  resource_id TEXT NOT NULL DEFAULT '',
  previous_json TEXT,
  new_json TEXT,
  ip_address TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_control_config_revisions_cfg ON control_config_revisions(config_id, revision);
CREATE INDEX IF NOT EXISTS idx_control_ui_revisions_scr ON ui_screen_revisions(screen_id, revision);
CREATE INDEX IF NOT EXISTS idx_control_schedules_due ON control_scheduled_releases(status, publish_at);
CREATE INDEX IF NOT EXISTS idx_control_audit_created ON control_audit_logs(created_at);

CREATE TABLE IF NOT EXISTS message_reactions (
  id TEXT PRIMARY KEY,
  message_type TEXT NOT NULL,
  message_id TEXT NOT NULL,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  emoji TEXT NOT NULL,
  created_at TEXT NOT NULL,
  UNIQUE (message_type, message_id, user_id, emoji)
);
CREATE INDEX IF NOT EXISTS idx_message_reactions_msg ON message_reactions(message_type, message_id);

CREATE TABLE IF NOT EXISTS post_drafts (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  status TEXT NOT NULL DEFAULT 'DRAFT',
  content TEXT NOT NULL DEFAULT '',
  thread_items_json TEXT NOT NULL DEFAULT '[]',
  media_items_json TEXT NOT NULL DEFAULT '[]',
  media_layout TEXT NOT NULL DEFAULT 'grid',
  poll_json TEXT,
  location_tag TEXT NOT NULL DEFAULT '',
  subscribers_only INTEGER NOT NULL DEFAULT 0,
  community_id TEXT,
  reply_to_post_id TEXT,
  reply_to_username TEXT,
  quoted_post_id TEXT,
  scheduled_for TEXT,
  repeat_rule TEXT NOT NULL DEFAULT 'once',
  reminder_5m_sent INTEGER NOT NULL DEFAULT 0,
  reminder_upcoming_sent INTEGER NOT NULL DEFAULT 0,
  collab_user_ids_json TEXT NOT NULL DEFAULT '[]',
  collab_hold_notified INTEGER NOT NULL DEFAULT 0,
  published_post_id TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_post_drafts_user_status ON post_drafts(user_id, status, updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_post_drafts_due ON post_drafts(status, scheduled_for);
CREATE INDEX IF NOT EXISTS idx_post_drafts_reminders ON post_drafts(status, reminder_5m_sent, updated_at);

CREATE TABLE IF NOT EXISTS collab_invites (
  id TEXT PRIMARY KEY,
  draft_id TEXT NOT NULL REFERENCES post_drafts(id) ON DELETE CASCADE,
  author_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  collaborator_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  status TEXT NOT NULL DEFAULT 'PENDING' CHECK(status IN ('PENDING', 'ACCEPTED', 'DECLINED')),
  created_at TEXT NOT NULL,
  responded_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_collab_invites_draft ON collab_invites(draft_id);
CREATE INDEX IF NOT EXISTS idx_collab_invites_collab ON collab_invites(collaborator_id, status);

CREATE TABLE IF NOT EXISTS user_sessions (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  family_id TEXT NOT NULL,
  refresh_token_hash TEXT UNIQUE NOT NULL,
  device_label TEXT NOT NULL DEFAULT '',
  platform TEXT NOT NULL DEFAULT 'web',
  ip_hash TEXT NOT NULL DEFAULT '',
  user_agent TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  last_used_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  revoked_at TEXT,
  replaced_by_id TEXT
);

CREATE INDEX IF NOT EXISTS idx_user_sessions_user ON user_sessions(user_id, revoked_at);
CREATE INDEX IF NOT EXISTS idx_user_sessions_family ON user_sessions(family_id);
CREATE INDEX IF NOT EXISTS idx_user_sessions_hash ON user_sessions(refresh_token_hash);

CREATE TABLE IF NOT EXISTS wallet_idempotency_keys (
  idempotency_key TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  endpoint TEXT NOT NULL,
  status_code INTEGER NOT NULL,
  response_json TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_wallet_idemp_user ON wallet_idempotency_keys(user_id, created_at);

CREATE TABLE IF NOT EXISTS security_events (
  id TEXT PRIMARY KEY,
  event_type TEXT NOT NULL,
  severity TEXT NOT NULL DEFAULT 'info',
  user_id TEXT,
  request_id TEXT NOT NULL DEFAULT '',
  ip_hash TEXT NOT NULL DEFAULT '',
  path TEXT NOT NULL DEFAULT '',
  detail_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_security_events_type_time ON security_events(event_type, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_security_events_user_time ON security_events(user_id, created_at DESC);

-- Boo Developer Portal, AI Account Agents & OAuth 2.0 ("Sign in with Boo")
CREATE TABLE IF NOT EXISTS developer_apps (
  id TEXT PRIMARY KEY,
  owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  website_url TEXT NOT NULL DEFAULT '',
  client_id TEXT UNIQUE NOT NULL,
  client_secret_hash TEXT NOT NULL,
  redirect_uris TEXT NOT NULL DEFAULT '[]',
  scopes TEXT NOT NULL DEFAULT 'profile:read',
  webhook_url TEXT NOT NULL DEFAULT '',
  webhook_secret TEXT NOT NULL DEFAULT '',
  is_active INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_developer_apps_owner ON developer_apps(owner_id, created_at DESC);

CREATE TABLE IF NOT EXISTS ai_agents (
  id TEXT PRIMARY KEY,
  app_id TEXT REFERENCES developer_apps(id) ON DELETE SET NULL,
  bot_user_id TEXT UNIQUE NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  mode TEXT NOT NULL DEFAULT 'llm',
  provider TEXT NOT NULL DEFAULT 'openai',
  model TEXT NOT NULL DEFAULT 'gpt-4o-mini',
  api_base_url TEXT NOT NULL DEFAULT '',
  api_key_encrypted TEXT NOT NULL DEFAULT '',
  system_prompt TEXT NOT NULL DEFAULT 'You are a helpful AI assistant on Boo. Answer clearly and concisely based on the post or thread context.',
  webhook_url TEXT NOT NULL DEFAULT '',
  is_active INTEGER NOT NULL DEFAULT 1,
  reply_in_posts INTEGER NOT NULL DEFAULT 1,
  reply_in_comments INTEGER NOT NULL DEFAULT 1,
  reply_in_collabs INTEGER NOT NULL DEFAULT 1,
  reply_in_quotes INTEGER NOT NULL DEFAULT 1,
  allow_boo_context INTEGER NOT NULL DEFAULT 0,
  allow_web_search INTEGER NOT NULL DEFAULT 1,
  only_verified_users INTEGER NOT NULL DEFAULT 0,
  allow_user_location INTEGER NOT NULL DEFAULT 0,
  allow_post_media INTEGER NOT NULL DEFAULT 0,
  allow_account_profiles INTEGER NOT NULL DEFAULT 0,
  allow_bio_websites INTEGER NOT NULL DEFAULT 0,
  allow_account_mentions INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ai_agents_owner ON ai_agents(owner_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_ai_agents_bot_active ON ai_agents(bot_user_id, is_active);

CREATE TABLE IF NOT EXISTS ai_invocation_logs (
  id TEXT PRIMARY KEY,
  agent_id TEXT NOT NULL REFERENCES ai_agents(id) ON DELETE CASCADE,
  trigger_post_id TEXT,
  trigger_comment_id TEXT,
  requester_id TEXT,
  reply_comment_id TEXT,
  status TEXT NOT NULL DEFAULT 'success',
  error_message TEXT NOT NULL DEFAULT '',
  latency_ms INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ai_logs_agent_time ON ai_invocation_logs(agent_id, created_at DESC);

CREATE TABLE IF NOT EXISTS oauth_authorization_codes (
  code TEXT PRIMARY KEY,
  client_id TEXT NOT NULL REFERENCES developer_apps(client_id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  redirect_uri TEXT NOT NULL,
  scope TEXT NOT NULL DEFAULT 'profile:read',
  code_challenge TEXT NOT NULL DEFAULT '',
  code_challenge_method TEXT NOT NULL DEFAULT '',
  expires_at TEXT NOT NULL,
  used_at TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS oauth_tokens (
  id TEXT PRIMARY KEY,
  client_id TEXT NOT NULL REFERENCES developer_apps(client_id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  access_token_hash TEXT UNIQUE NOT NULL,
  refresh_token_hash TEXT UNIQUE NOT NULL,
  scope TEXT NOT NULL DEFAULT 'profile:read',
  expires_at TEXT NOT NULL,
  revoked_at TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_oauth_tokens_user ON oauth_tokens(user_id, revoked_at);

-- Intelligent FYP Recommendation Engine & Performance Telemetry
CREATE TABLE IF NOT EXISTS post_telemetry_events (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  post_id TEXT NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
  event_type TEXT NOT NULL CHECK(event_type IN ('impression', 'dwell', 'skip', 'video_progress', 'video_complete', 'video_replay', 'profile_visit', 'expand', 'share')),
  dwell_ms INTEGER NOT NULL DEFAULT 0,
  video_watch_ms INTEGER NOT NULL DEFAULT 0,
  video_duration_ms INTEGER NOT NULL DEFAULT 0,
  completion_ratio REAL NOT NULL DEFAULT 0,
  content_type TEXT NOT NULL DEFAULT 'text',
  content_length INTEGER NOT NULL DEFAULT 0,
  is_background INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_fyp_events_user_time ON post_telemetry_events(user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_fyp_events_post_time ON post_telemetry_events(post_id, created_at DESC);

CREATE TABLE IF NOT EXISTS user_interest_profiles (
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  entity_type TEXT NOT NULL CHECK(entity_type IN ('topic', 'creator', 'format')),
  entity_key TEXT NOT NULL,
  affinity_score REAL NOT NULL DEFAULT 0,
  positive_signals REAL NOT NULL DEFAULT 0,
  negative_signals REAL NOT NULL DEFAULT 0,
  total_dwell_ms INTEGER NOT NULL DEFAULT 0,
  impressions INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (user_id, entity_type, entity_key)
);
CREATE INDEX IF NOT EXISTS idx_fyp_interests_user ON user_interest_profiles(user_id, entity_type, affinity_score DESC);

CREATE TABLE IF NOT EXISTS post_performance_stats (
  post_id TEXT PRIMARY KEY REFERENCES posts(id) ON DELETE CASCADE,
  impressions INTEGER NOT NULL DEFAULT 0,
  meaningful_reads INTEGER NOT NULL DEFAULT 0,
  fast_skips INTEGER NOT NULL DEFAULT 0,
  total_dwell_ms INTEGER NOT NULL DEFAULT 0,
  video_starts INTEGER NOT NULL DEFAULT 0,
  video_completions INTEGER NOT NULL DEFAULT 0,
  video_replays INTEGER NOT NULL DEFAULT 0,
  positive_engagements INTEGER NOT NULL DEFAULT 0,
  negative_feedbacks INTEGER NOT NULL DEFAULT 0,
  quality_score REAL NOT NULL DEFAULT 0.5,
  confidence REAL NOT NULL DEFAULT 0,
  distribution_stage TEXT NOT NULL DEFAULT 'SEED' CHECK(distribution_stage IN ('SEED', 'EXPANDING', 'VIRAL', 'COOLED')),
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_fyp_post_stats_stage ON post_performance_stats(distribution_stage, quality_score DESC);

CREATE TABLE IF NOT EXISTS user_feed_feedback (
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  post_id TEXT NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
  feedback_type TEXT NOT NULL CHECK(feedback_type IN ('more_like_this', 'less_like_this', 'not_interested', 'hide')),
  created_at TEXT NOT NULL,
  PRIMARY KEY (user_id, post_id, feedback_type)
);
CREATE INDEX IF NOT EXISTS idx_fyp_feedback_user ON user_feed_feedback(user_id, created_at DESC);

CREATE TABLE IF NOT EXISTS user_muted_creators (
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  muted_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at TEXT NOT NULL,
  PRIMARY KEY (user_id, muted_user_id)
);

-- High-throughput feed & engagement covering indexes
CREATE INDEX IF NOT EXISTS idx_posts_created_at_desc ON posts(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_posts_active_created ON posts(is_deleted, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_posts_original_post ON posts(original_post_id);
CREATE INDEX IF NOT EXISTS idx_posts_author_created ON posts(author_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_post_likes_post ON post_likes(post_id);
CREATE INDEX IF NOT EXISTS idx_post_comments_post ON post_comments(post_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_post_views_post ON post_views(post_id);
CREATE INDEX IF NOT EXISTS idx_follows_follower_target ON follows(follower_id, target_user_id);
CREATE INDEX IF NOT EXISTS idx_follows_target_follower ON follows(target_user_id, follower_id);
CREATE INDEX IF NOT EXISTS idx_bookmarks_user_post ON post_bookmarks(user_id, post_id);
CREATE INDEX IF NOT EXISTS idx_notifications_user_unread ON notifications(user_id, is_read, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_messages_recipient_unread ON messages(recipient_id, is_read, created_at DESC);

CREATE TABLE IF NOT EXISTS password_reset_tokens (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  email TEXT NOT NULL,
  code_hash TEXT NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  expires_at TEXT NOT NULL,
  used_at TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_pw_reset_user ON password_reset_tokens(user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_pw_reset_email ON password_reset_tokens(email, created_at DESC);




-- =============================================================================
-- 20. MONETIZATION FOUNDATION — double-entry ledger, settings, payment events
--     All money is stored as integer kobo (1 NGN = 100 kobo). Never floats.
--     Postgres-only hardening (immutability triggers, balance trigger, RLS)
--     lives in db/migrations/001_ledger_hardening.postgres.sql.
-- =============================================================================
CREATE TABLE IF NOT EXISTS ledger_accounts (
  id TEXT PRIMARY KEY,
  code TEXT NOT NULL UNIQUE,
  owner_user_id TEXT REFERENCES users(id) ON DELETE RESTRICT,
  kind TEXT NOT NULL CHECK(kind IN ('asset', 'liability', 'revenue', 'expense')),
  normal_side TEXT NOT NULL CHECK(normal_side IN ('DEBIT', 'CREDIT')),
  non_negative INTEGER NOT NULL DEFAULT 0,
  -- Cached balance for fast reads / overspend guard. The entries are authoritative;
  -- verifyLedgerIntegrity() recomputes and compares.
  balance_kobo BIGINT NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ledger_accounts_owner ON ledger_accounts(owner_user_id);

CREATE TABLE IF NOT EXISTS ledger_transactions (
  id TEXT PRIMARY KEY,
  reference TEXT NOT NULL UNIQUE,
  type TEXT NOT NULL,
  description TEXT NOT NULL,
  actor_id TEXT,
  actor_reason TEXT,
  related_type TEXT,
  related_id TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ledger_entries (
  id TEXT PRIMARY KEY,
  transaction_id TEXT NOT NULL REFERENCES ledger_transactions(id) ON DELETE RESTRICT,
  account_id TEXT NOT NULL REFERENCES ledger_accounts(id) ON DELETE RESTRICT,
  direction TEXT NOT NULL CHECK(direction IN ('DEBIT', 'CREDIT')),
  amount_kobo BIGINT NOT NULL CHECK(amount_kobo > 0),
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ledger_entries_tx ON ledger_entries(transaction_id);
CREATE INDEX IF NOT EXISTS idx_ledger_entries_account ON ledger_entries(account_id, created_at);

CREATE TABLE IF NOT EXISTS app_settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL,
  updated_by TEXT,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS app_settings_history (
  id TEXT PRIMARY KEY,
  key TEXT NOT NULL,
  old_value TEXT,
  new_value TEXT NOT NULL,
  changed_by TEXT,
  reason TEXT,
  changed_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS payment_events (
  id TEXT PRIMARY KEY,
  provider TEXT NOT NULL,
  event_key TEXT NOT NULL,
  event_type TEXT NOT NULL,
  payload_hash TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'RECEIVED' CHECK(status IN ('RECEIVED', 'PROCESSED', 'FAILED')),
  attempts INTEGER NOT NULL DEFAULT 0,
  last_error TEXT,
  received_at TEXT NOT NULL,
  processed_at TEXT,
  UNIQUE(provider, event_key)
);
