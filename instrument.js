/**
 * Error reporting for the proxy — Sentry, configured once, loaded first.
 *
 * ⚠️ IT MUST BE THE FIRST REQUIRE IN server.js. The SDK instruments `http` and
 * Express by patching them as they load; anything required before this runs
 * unpatched, and its requests and errors arrive without context.
 *
 * ⚠️ REQUEST BODIES NEVER LEAVE THIS BOX. Every paid route carries health data
 * in its body — meal text, body stats, and four body photos on the plan routes
 * — and Sentry's terms forbid sending it. `beforeSend` deletes the body,
 * cookies, query string and every header but three harmless ones, whatever the
 * SDK collected. The `Authorization` header is a user's Supabase token.
 *
 * Console breadcrumbs are dropped for the same reason: 70-odd log lines here,
 * and a log line is the easiest way for a value to escape unnoticed.
 *
 * ⚠️ `sendDefaultPii` DOES NOTHING IN @sentry/node 11. Collection is governed
 * by `dataCollection`, whose defaults are: every HTTP body (10 KB of it), all
 * headers, cookies, query strings, the caller's IP, and local variables on
 * stack frames — which here are parsed meal and body payloads. All of it is
 * switched off below, and `maxRequestBodySize: 'none'` stops the SDK from
 * buffering a body at all.
 *
 * ⚠️ NO PERFORMANCE TRACING. Spans are streamed in 11.x and carried the request
 * body and the user's IP as attributes that `beforeSend` never sees. Errors are
 * what this is for; tracing can come back once a real span has been inspected.
 *
 * ⚠️ ERRORS ARE CAPTURED BY server.js's FINAL ERROR HANDLER, NOT BY THE SDK.
 * `expressIntegration` would otherwise capture first, and the handler's own
 * call — the one with the 5xx gate and the request_id tag — would be dropped
 * as a duplicate.
 *
 * The DSN can come from SENTRY_DSN; the fallback is this project's own, which
 * is public by design (it can only submit events). Reporting therefore stays
 * on even on a host where nobody remembered to set the variable.
 */
require('dotenv').config();
const Sentry = require('@sentry/node');

const DEFAULT_DSN = 'https://7f60408d1b923c3a0345153b392826b1@o4512522946740224.ingest.us.sentry.io/4512522958536704';

/** Railway names its environment; anywhere else, a local run is development. */
const environment = process.env.RAILWAY_ENVIRONMENT_NAME || process.env.NODE_ENV || 'development';

const KEEP_HEADERS = new Set(['user-agent', 'content-type', 'content-length']);

/** `https://x/y?a=1#b` → `https://x/y`. */
function stripQuery(value) {
    return typeof value === 'string' ? value.replace(/[?#][^\s"')]*/g, '') : value;
}

/**
 * Error text can quote the data it choked on: Postgres puts whole rows into
 * "Failing row contains (…)" and "Key (col)=(value)", and Node's JSON.parse
 * quotes a slice of the body it failed on. The app's src/lib/sentry.ts
 * redacts the same patterns; this keeps the server's guarantee equal to it.
 */
function scrubMessage(text) {
    if (typeof text !== 'string') return text;
    return stripQuery(text)
        .replace(/Failing row contains .*$/gim, 'Failing row contains ([redacted])')
        .replace(/Key \((.*?)\)=\(.*$/gm, 'Key ($1)=([redacted])')
        .replace(/(invalid input (?:syntax|value) for (?:type |enum )?[\w ."]+?): \\?".*?\\?"/gi, '$1: [redacted]')
        .replace(/value \\?".*?\\?" is out of range/gi, 'value [redacted] is out of range')
        .replace(/"(?:[^"\\]|\\.)*" is not valid JSON/g, '[redacted] is not valid JSON')
        .replace(/(in JSON at position \d+)\s*\(line[^)]*\)/g, '$1');
}

/** Span and breadcrumb data: no query strings, no bodies, nothing nested past a URL. */
function scrubData(data) {
    if (!data || typeof data !== 'object') return data;
    const out = {};
    for (const [k, v] of Object.entries(data)) {
        if (/query|fragment|body|authorization|cookie|token|key/i.test(k)) continue;
        out[k] = typeof v === 'string' ? stripQuery(v) : v;
    }
    return out;
}

function scrubEvent(event) {
    if (event.message) event.message = scrubMessage(event.message);
    for (const ex of event.exception?.values ?? []) {
        if (ex.value) ex.value = scrubMessage(ex.value);
    }
    if (event.request) {
        delete event.request.data;
        delete event.request.cookies;
        delete event.request.query_string;
        if (event.request.url) event.request.url = stripQuery(event.request.url);
        if (event.request.headers) {
            event.request.headers = Object.fromEntries(
                Object.entries(event.request.headers).filter(([k]) => KEEP_HEADERS.has(k.toLowerCase())),
            );
        }
    }
    if (event.breadcrumbs) {
        event.breadcrumbs = event.breadcrumbs
            .filter(c => c.category !== 'console')
            .map(c => ({ ...c, message: scrubMessage(c.message), data: scrubData(c.data) }));
    }
    if (event.transaction) event.transaction = stripQuery(event.transaction);
    // No user identity on server events: the caller is only a bearer token.
    delete event.user;
    return event;
}

Sentry.init({
    dsn: process.env.SENTRY_DSN || DEFAULT_DSN,
    environment,
    release: process.env.RAILWAY_GIT_COMMIT_SHA || undefined,
    sendDefaultPii: false,

    dataCollection: {
        userInfo: false,
        httpBodies: [],
        cookies: false,
        urlQueryParams: false,
        httpHeaders: { request: { allow: [...KEEP_HEADERS] }, response: false },
        genAI: { inputs: false, outputs: false },
        mcp: { inputs: false, outputs: false },
        graphQL: { document: false, variables: false },
        databaseQueryData: false,
        stackFrameVariables: false,
    },
    integrations: [
        Sentry.httpIntegration({ maxRequestBodySize: 'none' }),
        Sentry.expressIntegration({ shouldHandleError: () => false }),
    ],

    beforeBreadcrumb: crumb => (crumb.category === 'console'
        ? null
        : { ...crumb, message: stripQuery(crumb.message), data: scrubData(crumb.data) }),
    beforeSend: scrubEvent,
});

module.exports = Sentry;
