User → [Connect button] → entitlement မရှိ → opt-in Dialog ("watch a short ad for 24h?" Watch / No thanks)
         (an ad is NEVER started by the Connect tap itself)
  │
  ▼
App → AdMob Rewarded Ad ပြ
  │
  ▼ (user ကြည့်ပြီး)
AdMob → App (onUserEarnedReward) — UX only, NOT trusted
  │
  ▼
AdMob → Backend (SSV callback, server-to-server)
  POST /api/reward/ssv
  ?transaction_id=abc123
  &custom_data=user:<uuid> | install:<uuid>
  &signature=<base64>
  &key_id=1
  &...
  │
  ▼
RewardHandler.SSVCallback:
  1. ECDSA verify (Google public keys, cached 24h)
     -> proves "Google sent this", NOT "this is our ad unit"
  2. ad_unit ∈ ADMOB_REWARDED_AD_UNIT_ID allow-list  (REQUIRED; empty = reject all)
     -> otherwise any AdMob publisher could aim their own ad unit's SSV URL at us
  3. timestamp fresh (<= 48h old, <= 10 min in the future; s / ms / µs accepted)
     -> a captured signed callback cannot be replayed later
  4. transaction_id replay စစ် (UNIQUE constraint)
  5. ad_config.reward_hours ဖတ် (24)
  6. custom_data parse → user / install
  7. INSERT entitlements (expires_at = stacked on current grant, +24h)
  Rejected callbacks still answer 200 (Google must not retry) but grant nothing.
  Logs show tx / ad_unit / owner kind only — never the signature or the owner UUID.
  SSV_DEV_SKIP=true bypasses 1-3 for local development (never in production).
  │
  ▼
App → GET /api/entitlement → 200 active
  │
  ▼
App → GET /api/vpn/config → tunnel ချိတ်