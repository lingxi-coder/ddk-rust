// Reduced from LingXi `harness-runtime/crates/telemetry/src/tengu/mcp.rs`: only what the tools here use.
//! `tengu_mcp_*` **analytics-event** schemas (2.1.252 registry/catalog/connect
//! slice, plus 2.1.251 §20a/§20b and §11 discovery-cache).
//!
//! ## Scope: 44 of the 55 provider-neutral oracle MCP analytics events
//!
//! An earlier revision of this doc claimed the two originally-ported names
//! were "the ONLY two confirmed real `tengu_mcp_*` ANALYTICS events at the
//! oracle; everything else with that prefix is a Statsig feature-flag name".
//! **That claim was false and has been retracted.** Scanning the 2.1.251
//! image for the analytics-bus call shape
//! `(?<![A-Za-z0-9_$])s\("tengu_mcp_[a-z0-9_]+"` returns **63 distinct event
//! names** in the local 2.1.252 oracle image. Of those, 10 are explicitly
//! excluded from this provider-neutral registry slice:
//!
//! - 6 first-party / IDE names (`tengu_mcp_ide_server_connection_*` and the
//!   other Anthropic- or IDE-specific families)
//! - 4 `tengu_mcp_channel_*` names
//!
//! That leaves **55 provider-neutral events**, among them
//! `tengu_mcp_server_connection_succeeded` / `_failed`,
//! `tengu_mcp_list_changed`, `tengu_mcp_listen_reopen`,
//! `tengu_mcp_sdk_generation`, `tengu_mcp_oauth_flow_start` / `_success` /
//! `_failure` / `_error`, `tengu_mcp_registry_fetch`,
//! `tengu_mcp_elicitation_shown` / `_response`,
//! and `tengu_mcp_first_party_auto_auth`.
//!
//! It IS separately true that a full-binary grep for the bare prefix
//! `tengu_mcp_` turns up 100+ hits of which many are **Statsig
//! feature-flag** names read via `I(name, default)` / `Ot(name, e)` (e.g.
//! `tengu_mcp_protocol_negotiation_http`,
//! `tengu_mcp_normalize_root_combinators`,
//! `tengu_mcp_connect_timeout_retry`). Those are ported as plain `&str`
//! constants passed to [`telemetry::flag_bool`] at their call sites and do
//! NOT belong in this count-locked event registry. But "not every
//! `tengu_mcp_*` string is an event" does not license "only two strings are
//! events", and conflating the two produced both the retracted claim below
//! and an under-modelled [`DegradedReason`].
//!
//! **This module deliberately ports 44 of the 55 provider-neutral names.** The
//! remaining 11 are an OPEN parity gap, not a closed one. Do not read
//! `NAMES.len()`, [`crate::tengu::ALL_EVENT_NAMES`], or the
//! `tengu_events.json` parity fixture as evidence that MCP analytics is
//! complete.
//!
//! The exact remaining 11 provider-neutral oracle names not registered here are:
//! `tengu_mcp_instructions_pool_change`,
//! `tengu_mcp_dropped_tools_pool_change`,
//! `tengu_mcp_skills_funnel`,
//! `tengu_mcp_arg_trailing_invoke_suffix`,
//! `tengu_mcp_description_contains_toolcall_xml`,
//! `tengu_mcp_dialog_choice`,
//! `tengu_mcp_multidialog_choice`,
//! `tengu_mcp_proxy_needs_approval_retry`,
//! `tengu_mcp_registry_fetch`,
//! `tengu_mcp_sdk_generation`,
//! and `tengu_mcp_tripwire`.
//!
//! ## Newly re-extracted 2.1.252 call sites in this parity pass
//!
//! The local 2.1.252 oracle dump was re-extracted before this edit. Exact
//! payload literals added in this pass include:
//!
//! - `tengu_mcp_add` — `s("tengu_mcp_add",{type:c(M),scope:c(A),source:w("command"),transport:c(M),transportExplicit:T,looksLikeUrl:H})`,
//!   plus the JSON import arm `s("tengu_mcp_add",{scope:c(m),source:w("json"),type:h})`
//!   and the Desktop import arm `s("tengu_mcp_add",{scope:c(g),platform:c(a),source:w("desktop")})`.
//! - `tengu_mcp_delete` / `_get` / `_list` / `_login` / `_logout` —
//!   `s("tengu_mcp_delete",{name:s,scope:c(C)})`, `s("tengu_mcp_get",{name:s})`,
//!   `s("tengu_mcp_list",{})`, `s("tengu_mcp_login",{})`,
//!   and `s("tengu_mcp_logout",{})`.
//! - `tengu_mcp_command_inline` —
//!   `s("tengu_mcp_command_inline",{action:c(S)})`.
//! - `tengu_mcp_elicitation_shown` / `_response` —
//!   `s("tengu_mcp_elicitation_shown",{mode:c(ae)})` and
//!   `s("tengu_mcp_elicitation_response",{mode:c(ae),action:c(...)})`.
//! - `tengu_mcp_input_missing_required` —
//!   `s("tengu_mcp_input_missing_required",{toolName:Un(e.name),isMcp:!0,toolUseID:ve(t),messageID:ve(_),toolInputSizeBytes:W,requiredCount:fn.requiredCount,missingCount:fn.missingCount,presentKeyCount:fn.presentKeyCount,maxStringValueLen:fn.maxStringValueLen,hasPseudoTagDebris:fn.hasPseudoTagDebris,...rpe(o.agentContext),queryChainId:ve(o.queryTracking?.chainId),queryDepth:o.queryTracking?.depth,...A&&{mcpServerType:c(A)},...x&&{mcpServerBaseUrl:gg(x)},...C&&{requestId:ve(C)},...k6(e.name,M),...e.mcpInfo?.pluginTelemetry})`.
//! - `tengu_mcp_large_result_handled` — truncation arms emit
//!   `{outcome,reason,sizeEstimateTokens}` and the persisted-file arm also emits
//!   `{persistedSizeChars,resultType,blockCount,persistedAs}`.
//! - `tengu_mcp_pending_call` —
//!   `s("tengu_mcp_pending_call",{requestedCount:o.length,connectedCount:M.length,cachedCount:F.length,failedCount:U.length,pendingCount:B.length,needsAuthCount:W.length,disabledCount:z.length,unconfiguredCount:pe.length,unknownCount:me.length,waitMs:A,matched:ge,matchType:w("wait"),success:ge})`.
//! - `tengu_mcp_servers` —
//!   `s("tengu_mcp_servers",{enterprise,global,project,user,plugin,agent,claudeai})`.
//! - `tengu_mcp_tool_result_ended_turn` —
//!   `s("tengu_mcp_tool_result_ended_turn",{queryChainId:B,queryDepth:W,source:c(e)})`.
//! - `tengu_mcp_tools_commands_loaded` —
//!   `s("tengu_mcp_tools_commands_loaded",{tools_count:_.length,commands_count:P.length,commands_metadata_length:U})`.
//! - `tengu_mcp_tools_refreshed_mid_turn` —
//!   `s("tengu_mcp_tools_refreshed_mid_turn",{oldMcpCount:fo,newMcpCount:di,recovered:fo===0&&di>0})`.
//! - `tengu_mcp_oauth_flow_failure` — XAA-only:
//!   `s("tengu_mcp_oauth_flow_failure",{authMethod:w("xaa"),xaaFailureStage:c(C),idTokenCacheHit:S})`.
//! - `tengu_mcp_session_expired` — at least
//!   `{errorCode?,transportType,...identitySpread,mcpServerName?,mcpToolName?}`.
//! - `tengu_mcp_list_paginated` —
//!   `s("tengu_mcp_list_paginated",{method:c(e),pageCount:t,itemCount:o,outcome:c(r),source:c(d)})`
//!   and the later helper
//!   `s("tengu_mcp_list_paginated",{method:c(e),pageCount:t,itemCount:r,outcome:c(o)})`.
//! - `tengu_mcp_reconcile` —
//!   `s("tengu_mcp_reconcile",{caller:_,desiredCount:j.size,currentCount:B.size,toRemoveCount:oe.length,toAddCount:G.length,toReplaceCount:De.length,retainedPluginCount:re.size})`.
//!
//! ## The previously ported events
//!
//! - `tengu_mcp_start` — emitted by the `mcp serve` CLI path once the local
//!   stdio server runtime is initialized and just before it enters the request
//!   loop. Oracle 2.1.252 call site:
//!   `s("tengu_mcp_start",{transport:c("stdio")})`.
//! - `tengu_mcp_server_config_invalid` — `mcp/src/connection.rs`'s
//!   `Transport::connect_time_url_error` / `config_error` paths already
//!   compute the oracle's `INVALID_CONFIG` classification. Oracle call
//!   site: `s("tengu_mcp_server_config_invalid",{transportType:c(t.type
//!   ??"stdio"),field:w("url"),source:w(t.configError?"loader":"connect")})`.
//! - `tengu_mcp_server_connection_succeeded` — emitted after a live connect
//!   completes and its catalog is loaded. Oracle 2.1.252 carries
//!   `connectionDurationMs`, `transportType`, `scope`, `isPlugin`, and, on the
//!   modern path, negotiation/probe fields.
//! - `tengu_mcp_server_connection_failed` — emitted on connect failure, from
//!   early classified failures and the timed live-connect path. Oracle 2.1.252
//!   carries `transportType`, `errorCode`, and on the timed path also
//!   `connectionDurationMs`, `errorClassName`, `errorMessageHash`, and the
//!   same connection-shape fields the success event carries.
//! - `tengu_mcp_tools_listed` — emitted once per successful `tools/list`.
//!   Oracle call site: `s("tengu_mcp_tools_listed",{transportType:c(e.config.type
//!   ??"stdio"),listDurationMs:Date.now()-o,toolCount:L.length,
//!   alwaysLoadCount:Q(L,(E)=>E.alwaysLoad===!0),discoverySource:c(r),..._,
//!   mcpServerName:EA(ln(e.name),HT(e.name,e.config))})`.
//! - `tengu_mcp_degraded` — see [`DegradedReason`].
//! - `tengu_mcp_discovery_source` — §11 discovery-cache observability. See
//!   [`DiscoverySourcePayload`] for the two oracle call sites (a fresh/stale
//!   HIT, and a MISS gated by `Ko`) and `mcp::discovery_cache`'s module doc
//!   for what this port actually wires (today: the MISS side only).
//! - `tengu_mcp_list_changed` — emitted after a successful
//!   `tools/prompts/resources` refresh triggered by an inbound
//!   `notifications/*/list_changed`. For `tools`, the oracle also carries
//!   `newCount` and, when the prior list is known, `previousCount`.
//! - `tengu_mcp_resource_templates_fetched` — emitted when
//!   `resources/templates/list` succeeds, carrying `template_count`.
//! - `tengu_mcp_listen_reopen` — emitted when the registry opens, reopens,
//!   gives up, exhausts its reopen budget, or parks a modern
//!   `subscriptions/listen` stream, carrying the privacy-safe server key hash
//!   plus outcome/attempt count/trigger.
//! - `tengu_mcp_reset_mcpjson_choices` — emitted at CLI command entry for
//!   `mcp reset-project-choices`; empty payload.
//! - `tengu_mcp_tool_auto_backgrounded` — emitted by the MCP tool dispatcher
//!   when a long-running call is moved into the background. Its historical
//!   constant remains in [`super::tool`], but the wire prefix makes this MCP
//!   analytics block its registry home.
//!
//! ## `listDurationMs` measures `tools/list` ALONE
//!
//! Oracle `yt` (@182326900): `let d=Date.now(), …, h=await …"tools/list"…,
//! _=yn(e,h,d,"live",r)`, and inside `yn`: `listDurationMs:Date.now()-o`
//! with `o` bound to that `d`. The timer opens immediately before the
//! `tools/list` round-trip and closes immediately after it — no
//! `resources/list` or `prompts/list` call sits inside the window.
//!
//! ## `mcpServerName` is GATED, and absent for ordinary servers
//!
//! The oracle does NOT attach the raw server name unconditionally. It
//! computes `P = EA(ln(e.name), HT(e.name, e.config))` where
//! `EA(n,e){return e?Vo(n):void 0}` (@153570482) — returning `undefined`,
//! which the object spread DROPS, unless the predicate holds. The predicate
//! `HT(e,t)` (@156027690) is:
//!
//! ```text
//! function HT(e,t){
//!   if(t===void 0){ if(Z3t.has(e))return!0; return $M(void 0,void 0) }
//!   if(dM(e,t))return!0;                                   // first-party stdio
//!   if("url"in t&&X7e(t.url)&&ln(e)===uy)return!0;         // first-party url
//!   return $M(t.type,vAe(t))
//! }
//! function dM(e,t){return C6(t)&&(OH(e)||F6(e))}           // stdio AND name in {Ed,e0}
//! function $M(e,t){
//!   if(process.env.CLAUDE_CODE_ENTRYPOINT==="local-agent")return!0;
//!   if(e==="claudeai-proxy")return!0;
//!   if(t&&tM(t))return!0;                                   // official registry url
//!   if(t&&rA(t))return!0;                                   // anthropic /v1/design/ url
//!   return!1
//! }
//! ```
//!
//! Every arm is a FIRST-PARTY test: a built-in Anthropic stdio server
//! (`OH`/`F6` compare `ln(name)` against two fixed constants), a
//! `claudeai-proxy` transport, an official-registry URL, or an
//! Anthropic-issued design URL. For an ordinary user-configured server —
//! `acme-internal-payroll` in someone's `.mcp.json` — `HT` is **false** and
//! the oracle emits `tengu_mcp_tools_listed` / `tengu_mcp_degraded` with no
//! `mcpServerName` key at all.
//!
//! Modelling the field as required-and-always-populated therefore did not
//! just diverge from the oracle, it turned a private server name into an
//! analytics dimension on every connect. The field is now
//! `Option<Verified>`; see [`server_name_gate`] for what this port can and
//! cannot evaluate.
//!
//! ## Privacy-safe `..._` identity spread
//!
//! Every per-server emission above also spreads `_ = Xe(e.config, e.name)`
//! (@182372738): `function Xe(e,t){let o=Og(e),r=t?{mcpServerKeyHash:tP(t)}:{};
//! if(o)return{mcpServerBaseUrl:o,...r};return r}` — i.e. an optional
//! `mcpServerBaseUrl` plus `mcpServerKeyHash`, the hashed identifier the
//! oracle carries in place of the raw name. `tP` is SHA-256 of the configured
//! server name truncated to 12 lowercase hex characters; the misleadingly
//! named base-URL dimension is likewise a 12-character SHA-256 prefix of the
//! credential/query/fragment-free normalized URL. Producers must never place
//! either raw value in these analytics dimensions.

/// `tengu_mcp_server_config_invalid` — a server's config failed the
/// connect-time (or loader-time) URL/shape re-validation.
pub const START: &str = "tengu_mcp_start";
/// `tengu_mcp_server_config_invalid` — a server's config failed the
/// connect-time (or loader-time) URL/shape re-validation.
pub const SERVER_CONFIG_INVALID: &str = "tengu_mcp_server_config_invalid";
/// `tengu_mcp_server_connection_succeeded` — a live connect plus catalog load
/// completed.
pub const SERVER_CONNECTION_SUCCEEDED: &str = "tengu_mcp_server_connection_succeeded";
/// `tengu_mcp_server_connection_failed` — a connect attempt failed.
pub const SERVER_CONNECTION_FAILED: &str = "tengu_mcp_server_connection_failed";
/// `tengu_mcp_tools_listed` — a `tools/list` round-trip completed and the
/// tool set was bound.
pub const TOOLS_LISTED: &str = "tengu_mcp_tools_listed";
/// `tengu_mcp_degraded` — one of the §20a tool-schema classifications (or
/// the process-global validator-unavailable fallback) fired at least once.
pub const DEGRADED: &str = "tengu_mcp_degraded";
/// `tengu_mcp_discovery_source` — §11 discovery-cache observability. See
/// [`DiscoverySourcePayload`].
pub const DISCOVERY_SOURCE: &str = "tengu_mcp_discovery_source";
/// `tengu_mcp_list_changed` — a `list_changed` refresh completed.
pub const LIST_CHANGED: &str = "tengu_mcp_list_changed";
/// `tengu_mcp_resource_templates_fetched` — `resources/templates/list`
/// succeeded.
pub const RESOURCE_TEMPLATES_FETCHED: &str = "tengu_mcp_resource_templates_fetched";
/// `tengu_mcp_listen_reopen` — a modern `subscriptions/listen` stream opened,
/// reopened, gave up, exhausted budget, or parked.
pub const LISTEN_REOPEN: &str = "tengu_mcp_listen_reopen";
/// `tengu_mcp_reset_mcpjson_choices` — CLI `mcp reset-project-choices`
/// command-entry event, empty payload.
pub const RESET_MCPJSON_CHOICES: &str = "tengu_mcp_reset_mcpjson_choices";
/// `tengu_mcp_auth_config_authenticate` — a user-triggered authenticate action
/// started for an MCP server.
pub const AUTH_CONFIG_AUTHENTICATE: &str = "tengu_mcp_auth_config_authenticate";
/// `tengu_mcp_auth_config_clear` — a user-triggered credential-clear action
/// started for an MCP server.
pub const AUTH_CONFIG_CLEAR: &str = "tengu_mcp_auth_config_clear";
/// `tengu_mcp_oauth_browser_open` — the authorization URL was surfaced and a
/// browser open was attempted or skipped.
pub const OAUTH_BROWSER_OPEN: &str = "tengu_mcp_oauth_browser_open";
/// `tengu_mcp_oauth_flow_start` — standard MCP OAuth flow started.
pub const OAUTH_FLOW_START: &str = "tengu_mcp_oauth_flow_start";
/// `tengu_mcp_oauth_flow_success` — standard MCP OAuth flow completed.
pub const OAUTH_FLOW_SUCCESS: &str = "tengu_mcp_oauth_flow_success";
/// `tengu_mcp_oauth_flow_error` — standard MCP OAuth flow errored or was
/// canceled.
pub const OAUTH_FLOW_ERROR: &str = "tengu_mcp_oauth_flow_error";
/// `tengu_mcp_oauth_refresh_success` — a standard MCP OAuth refresh
/// succeeded.
pub const OAUTH_REFRESH_SUCCESS: &str = "tengu_mcp_oauth_refresh_success";
/// `tengu_mcp_oauth_refresh_failure` — a standard MCP OAuth refresh failed.
pub const OAUTH_REFRESH_FAILURE: &str = "tengu_mcp_oauth_refresh_failure";
/// `tengu_mcp_oauth_token_persist_failed` — token persistence failed.
pub const OAUTH_TOKEN_PERSIST_FAILED: &str = "tengu_mcp_oauth_token_persist_failed";
/// `tengu_mcp_oauth_issuer_echo_mismatch` — issuer echo validation observed a
/// mismatch.
pub const OAUTH_ISSUER_ECHO_MISMATCH: &str = "tengu_mcp_oauth_issuer_echo_mismatch";
/// `tengu_mcp_server_needs_auth` — a server connect attempt concluded that the
/// server needs authentication.
pub const SERVER_NEEDS_AUTH: &str = "tengu_mcp_server_needs_auth";
/// `tengu_mcp_tool_call_auth_error` — a tool call hit an auth failure after
/// retry handling.
pub const TOOL_CALL_AUTH_ERROR: &str = "tengu_mcp_tool_call_auth_error";
/// `tengu_mcp_add` — CLI `mcp add` command entry.
pub const ADD: &str = "tengu_mcp_add";
/// `tengu_mcp_delete` — CLI `mcp remove` command entry.
pub const DELETE: &str = "tengu_mcp_delete";
/// `tengu_mcp_get` — CLI `mcp get` command entry.
pub const GET: &str = "tengu_mcp_get";
/// `tengu_mcp_list` — CLI `mcp list` command entry.
pub const LIST: &str = "tengu_mcp_list";
/// `tengu_mcp_login` — CLI `mcp login` command entry.
pub const LOGIN: &str = "tengu_mcp_login";
/// `tengu_mcp_logout` — CLI `mcp logout` command entry.
pub const LOGOUT: &str = "tengu_mcp_logout";
/// `tengu_mcp_command_inline` — inline `/mcp` control handling.
pub const COMMAND_INLINE: &str = "tengu_mcp_command_inline";
/// `tengu_mcp_elicitation_shown` — an inbound elicitation was surfaced.
pub const ELICITATION_SHOWN: &str = "tengu_mcp_elicitation_shown";
/// `tengu_mcp_elicitation_response` — an inbound elicitation was answered.
pub const ELICITATION_RESPONSE: &str = "tengu_mcp_elicitation_response";
/// `tengu_mcp_input_missing_required` — MCP input omitted required keys.
pub const INPUT_MISSING_REQUIRED: &str = "tengu_mcp_input_missing_required";
/// `tengu_mcp_large_result_handled` — large-result truncation/persist handling.
pub const LARGE_RESULT_HANDLED: &str = "tengu_mcp_large_result_handled";
/// `tengu_mcp_pending_call` — pending MCP-server readiness telemetry.
pub const PENDING_CALL: &str = "tengu_mcp_pending_call";
/// `tengu_mcp_servers` — scope-bucket inventory telemetry.
pub const SERVERS: &str = "tengu_mcp_servers";
/// `tengu_mcp_tool_result_ended_turn` — an MCP tool result ended the turn.
pub const TOOL_RESULT_ENDED_TURN: &str = "tengu_mcp_tool_result_ended_turn";
/// `tengu_mcp_tools_commands_loaded` — prefetched MCP tool/command counts.
pub const TOOLS_COMMANDS_LOADED: &str = "tengu_mcp_tools_commands_loaded";
/// `tengu_mcp_tools_refreshed_mid_turn` — mid-turn MCP tool refresh delta.
pub const TOOLS_REFRESHED_MID_TURN: &str = "tengu_mcp_tools_refreshed_mid_turn";
/// `tengu_mcp_oauth_flow_failure` — XAA-only OAuth flow failure telemetry.
pub const OAUTH_FLOW_FAILURE: &str = "tengu_mcp_oauth_flow_failure";
/// `tengu_mcp_session_expired` — a tool call hit a stale session or dropped
/// response.
pub const SESSION_EXPIRED: &str = "tengu_mcp_session_expired";
/// `tengu_mcp_list_paginated` — paginated MCP list traversal telemetry.
pub const LIST_PAGINATED: &str = "tengu_mcp_list_paginated";
/// `tengu_mcp_reconcile` — live registry diff telemetry.
pub const RECONCILE: &str = "tengu_mcp_reconcile";

/// Registry block — order is locked (append-only). Consumed by
/// [`crate::tengu::ALL_EVENT_NAMES`].
pub const NAMES: &[&str] = &[
    SERVER_CONFIG_INVALID,
    SERVER_CONNECTION_SUCCEEDED,
    SERVER_CONNECTION_FAILED,
    TOOLS_LISTED,
    DEGRADED,
    DISCOVERY_SOURCE,
    LIST_CHANGED,
    RESOURCE_TEMPLATES_FETCHED,
    LISTEN_REOPEN,
    RESET_MCPJSON_CHOICES,
    super::tool::MCP_TOOL_AUTO_BACKGROUNDED,
    START,
    AUTH_CONFIG_AUTHENTICATE,
    AUTH_CONFIG_CLEAR,
    OAUTH_BROWSER_OPEN,
    OAUTH_FLOW_START,
    OAUTH_FLOW_SUCCESS,
    OAUTH_FLOW_ERROR,
    OAUTH_REFRESH_SUCCESS,
    OAUTH_REFRESH_FAILURE,
    OAUTH_TOKEN_PERSIST_FAILED,
    OAUTH_ISSUER_ECHO_MISMATCH,
    SERVER_NEEDS_AUTH,
    TOOL_CALL_AUTH_ERROR,
    ADD,
    DELETE,
    GET,
    LIST,
    LOGIN,
    LOGOUT,
    COMMAND_INLINE,
    ELICITATION_SHOWN,
    ELICITATION_RESPONSE,
    INPUT_MISSING_REQUIRED,
    LARGE_RESULT_HANDLED,
    PENDING_CALL,
    SERVERS,
    TOOL_RESULT_ENDED_TURN,
    TOOLS_COMMANDS_LOADED,
    TOOLS_REFRESHED_MID_TURN,
    OAUTH_FLOW_FAILURE,
    SESSION_EXPIRED,
    LIST_PAGINATED,
    RECONCILE,
];
