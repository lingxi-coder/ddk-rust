# DDK HTTP

Use `ddk-http = { path = "../ddk-http" }` in a sibling crate. Run
`cargo run --example round_trip` here to start a temporary loopback service and exercise
a public GET, an authorized broker call and a denied user. No external account is required.

## Outbound

`HttpNode::get("fetch", "https://example.org/api", "reply")` expects a JSON response with a
2xx status and writes `{"status":200,"data":...}` to `reply`. For other methods, build a config
with `HttpNode::config(name, method, url, output)`, set the body, headers, auth, timeout and
response handling, then pass it to `HttpNode::new`. Types are re-exported under `actions`.

The [Data Graph HTTP executor](../data-graph/src/action/http.rs) supplies interpolation,
egress checks, timeouts, retry handling and approval arguments. Private addresses are blocked
by default. Keep the local policy override in the example confined to trusted test endpoints.

- Each policy shares a connection pool across calls. Changing the network rules creates a new pool.
- The default decoded response limit is 8 MiB for JSON and text. Set a different cap with
  `HttpActionPolicy::new().max_response_bytes(bytes)`. Parsing JSON may use additional memory.
- Set `config.rate_limit = Some(RateLimit { max_requests: 10, window_ms: 1000 })` to admit
  at most ten attempts per rolling second per executor. Both values must be positive.
  Retries count toward the limit. Authorization, queueing and transmission share the node timeout.
- `with_auth(guard)` checks a host identity before dispatch. See [ddk-auth](../ddk-auth).
- `with_broker(broker, acting, resource, scopes)` requests a Bearer token at send time.
  Use a fixed HTTPS resource without query, fragment or embedded credentials, and leave
  `HttpAuth::None`. The broker authorizes the agent. Add a guard to require user authorization too.
  Broker calls disallow redirects, conflicting Host or Authorization headers and edited approvals.
  Inline authentication and custom request headers also disable redirects.
- Keep secrets out of graph inputs. The broker injects its header after approval. Response bodies
  are application data and enter graph state, so avoid endpoints that echo credentials.

## Inbound

Register a clone of `HttpTriggerNode` at START. Mount the original node's
`router(path, MethodFilter::POST, Arc::new(graph))` in the host's Axum server.
Use `protected(name, input, reply, extractor, guard)` with a verified request context extractor,
or explicitly select `public(name, input, reply)`. The host owns TLS and listener lifecycle.

Every request starts a separate graph thread. The input channel gets the JSON body or null
for an empty request. Only the reply channel is returned as JSON. Headers and query strings
are excluded from graph input. Defaults are 1 MiB and 30 seconds, adjustable via `with_limits`.
Responses include 400 for malformed JSON, 401 for missing or invalid authentication, 403 for
denied access, 413 for oversized bodies, 504 for timeouts and 500 for graph or reply errors.

See [round_trip.rs](examples/round_trip.rs) and [the protected ingress tests](tests/http.rs).
