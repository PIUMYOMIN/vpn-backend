User taps CONNECT while disconnected
  │
  ├─ ad ready ───────────► rewarded ad shown straight away (button reads "WATCH AD & CONNECT")
  │                         └► AdMob SSV callback → 6h is added to/starts entitlement → app connects
  │
  └─ no ad (no fill / ad SDK blocked by consent / not configured / load failed)
        │                      button reads "CONNECT AS GUEST"
        ▼
   POST /api/entitlement/fallback           (only after the tap, never on background pre-load)
        │
        ├─ owner already has active time ─► 200 active, nothing consumed
        ├─ last attempt < FALLBACK_COOLDOWN ► 429 {error: fallback_cooldown, retry_after_seconds}
        ├─ random >= FALLBACK_PERCENT ─────► 200 {active:false, error: fallback_not_selected}
        └─ granted ──────────────────────► 200 active, expires in FALLBACK_MINUTES (granted_by=fallback_free)
                                             └► app connects as a guest

While connected, the "watch ad to extend" button needs an ad (stacks +6h onto the current time).
Defaults: FALLBACK_PERCENT=100, FALLBACK_MINUTES=30, FALLBACK_COOLDOWN=24h.
