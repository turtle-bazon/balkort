# balkort v2 Plan

balkort v1 is complete. v2 focuses on performance, robustness, and HTTP/2 maturity.

## v1 (complete)
- Async HTTP/1.1 + HTTP/2 (h2) clients
- Redirects (3xx), timeouts, cookies (jar), HTTPS, TLS verification
- H2 request body, response streaming (on-data), proxy (HTTP_PROXY/:proxy)
- Unified API: http-get, http-post, http-head, http-put, http-delete, http-request

## v2 features

### 1. Connection reuse / keep-alive (HIGH PRIORITY)
**Goal**: Cache TCP connections by host:port and reuse for subsequent requests.

**Approach**:
- Extract the send+read logic in `%http1-request-raw` into a reusable closure `send-and-read` that takes a connection.
- Add a connection pool: hash table keyed by "host:port" -> list of idle connections.
- On request: check pool first. If pooled conn exists, reuse it (send + register read). Else connect.
- On response complete: if keep-alive (Connection: keep-alive or HTTP/1.1 default), return to pool. Else close.
- On error/timeout: remove from pool, close.
- Add `:keep-alive` option (default t).

**Files**: `balkort/src/http1-client.lisp`

**Risk**: High — deeply nested response parsing needs restructuring. Recommend dedicated session with careful testing.

### 2. HTTP/2 connection reuse (multiplexing)
**Goal**: Reuse a single H2 connection for multiple concurrent requests.

**Approach**:
- Maintain a connection pool of H2 connections keyed by host:port.
- Each request gets a unique stream ID (odd numbers, incrementing).
- Multiplex: send HEADERS on new stream, receive response on that stream.
- Track stream state per request.
- Handle server push (PUSH_PROMISE) optionally.

**Files**: `balkort/src/http2-client.lisp`

**Risk**: Medium — needs stream ID management and per-stream response parsing.

### 3. Request/response body streaming (H2)
**Goal**: Stream large request/response bodies without buffering.

**Approach**:
- Add `:on-data` callback to H2 client (already in HTTP/1).
- Send request body as DATA frames (chunked).
- Receive response body as DATA frames, call on-data per chunk.
- Support flow control (WINDOW_UPDATE).

**Files**: `balkort/src/http2-client.lisp`

### 4. TLS certificate verification (CA bundle)
**Goal**: Verify server certificates against system CA store.

**Approach**:
- Already partially implemented via `:verify` option.
- Need to pass CA cert paths properly.
- Add hostname verification.

**Files**: `balkort/src/http1-client.lisp`, `balkort/src/http2-client.lisp`

### 5. Proxy support (HTTPS CONNECT)
**Goal**: Support HTTP_PROXY/HTTPS_PROXY with CONNECT tunneling for HTTPS.

**Approach**:
- For HTTP URLs through proxy: send full URL (already done).
- For HTTPS URLs through proxy: send CONNECT, then TLS handshake through tunnel.
- Needs integration with cl-pnet-tls client.

**Files**: `balkort/src/http1-client.lisp`

### 6. Timeouts (H2)
**Goal**: Add request timeouts to H2 client.

**Approach**:
- Use cl-pnet:timer-start like HTTP/1.
- On timeout, close connection and call on-error.

**Files**: `balkort/src/http2-client.lisp`

### 7. Redirects (H2)
**Goal**: Follow 3xx redirects in H2 client.

**Approach**:
- Similar to HTTP/1 redirect following.
- Handle 301/302/303/307/308.

**Files**: `balkort/src/http2-client.lisp`

### 8. Cookies (H2)
**Goal**: Cookie jar support for H2 client.

**Approach**:
- Parse Set-Cookie from response headers.
- Send Cookie header on subsequent requests.

**Files**: `balkort/src/http2-client.lisp`

### 9. Error handling & robustness
**Goal**: Better error reporting, retry logic, connection failure handling.

**Approach**:
- Distinguish connection errors, timeouts, parse errors.
- Add retry with backoff.
- Handle partial responses.

### 10. Tests
**Goal**: Comprehensive test suite for balkort.

**Approach**:
- Unit tests for URL parsing, header building, response parsing.
- Integration tests against local HTTP/1 and H2 servers.
- Test keep-alive, redirects, cookies, timeouts.

## Priority order
1. Connection reuse (keep-alive) — biggest perf win
2. H2 connection reuse (multiplexing)
3. H2 timeouts + redirects + cookies (parity with HTTP/1)
4. Request/response streaming (H2)
5. TLS verification improvements
6. Proxy HTTPS (CONNECT)
7. Tests
8. Error handling & robustness

## Dependencies
- cl-pnet (TCP/TLS/UDP)
- cl-pnet-tls (TLS client)
- pesekey (HTTP parsing, variables)
EOF
echo done