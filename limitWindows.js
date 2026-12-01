/**
 * Calendar windows in the USER'S zone, for the allowances a user can see.
 *
 * Pure: no I/O, no reads of the process's own clock or zone. Every function
 * takes the instant it reasons about, so a test can pin it and the server's
 * `TZ` cannot leak in — `Date#getHours` and friends are never called here, only
 * `Date.UTC` and `Intl.DateTimeFormat` with an explicit `timeZone`.
 *
 * ⚠️ THE ZONE ONLY PICKS BOUNDARIES. It decides where "today" and "this month"
 * start and end for the swap, prep and generation allowances. It never sizes
 * an allowance, and it never touches the monthly SPEND budget, which stays on
 * the UTC month — see `utcMonthWindow` in server.js for why.
 */

'use strict';

const HOUR_MS = 60 * 60 * 1000;

/** Longer than any IANA name (the longest is ~32) and short enough to log. */
const MAX_ZONE_LENGTH = 64;

/**
 * ⚠️ A CHARSET GATE BEFORE ICU SEES THE STRING. `Intl` would refuse most junk
 * on its own, but this keeps header text that is plainly not a zone name —
 * spaces, commas from a duplicated header, quotes, control characters — out of
 * ICU and out of the log line that names a bad value.
 *
 * ⚠️ THE FIRST CHARACTER MUST BE A LETTER, which is what rules out OFFSET
 * zones. ICU (Node 24) accepts `+0424`, `-2359`, `+05:30` as a `timeZone`, at
 * MINUTE granularity and out to ±23:59. Accepted, they let a client name the
 * offset whose local time is 23:59 right now, so every day window it opened
 * reset within a minute — ten swaps a minute instead of ten a day, and during
 * a Supabase outage the day is the only bound a swap has. Every IANA name
 * starts with a letter, including the fixed-offset ones phones can report
 * (`Etc/GMT+5`, `EST5EDT`), and those only come in whole hours from -12 to +14.
 * `isValidZone` also refuses a canonical name that starts with a sign, in case
 * some ICU build maps a lettered alias onto an offset.
 */
const ZONE_CHARSET = /^[A-Za-z][A-Za-z0-9_+\-/]*$/;

/**
 * Formatter cache, keyed by zone. Building a DateTimeFormat costs tens of
 * microseconds and every boundary computation formats several instants.
 *
 * ⚠️ BOUNDED BY CLEARING, because `Intl` accepts zone names case-insensitively
 * — `america/denver`, `AMERICA/DENVER` and every mix in between are distinct
 * keys a client could cycle through. Callers in server.js pass the CANONICAL
 * name `resolveZone` returns, so in practice this holds a few hundred entries.
 */
const MAX_CACHED_FORMATTERS = 1000;
const formatters = new Map();

const formatterFor = (zone) => {
    let f = formatters.get(zone);
    if (f) return f;
    if (formatters.size >= MAX_CACHED_FORMATTERS) formatters.clear();
    f = new Intl.DateTimeFormat('en-US', {
        timeZone: zone,
        year: 'numeric', month: 'numeric', day: 'numeric',
        hour: 'numeric', minute: 'numeric', second: 'numeric',
        /* ⚠️ h23, NOT `hour12: false`. The latter formats midnight as "24" in
           some ICU builds, which would read as the NEXT day's 00:00 on the
           wrong date. */
        hourCycle: 'h23',
    });
    formatters.set(zone, f);
    return f;
};

/** The wall-clock fields of `ms` in `zone`. Month is 1-based. */
const localParts = (ms, zone) => {
    const out = {};
    for (const p of formatterFor(zone).formatToParts(new Date(ms))) {
        if (p.type !== 'literal') out[p.type] = Number(p.value);
    }
    return {
        year: out.year, month: out.month, day: out.day,
        hour: out.hour, minute: out.minute, second: out.second,
    };
};

/** Comparable integer for a calendar date: 2026-03-08 -> 20260308. */
const dateKey = (year, month, day) => year * 10000 + month * 100 + day;

const localDateKey = (ms, zone) => {
    const p = localParts(ms, zone);
    return dateKey(p.year, p.month, p.day);
};

/**
 * `zone`'s offset from UTC at instant `ms`, in ms (positive east of Greenwich).
 * Seconds-granular, which is what the formatter can see.
 */
const offsetAt = (ms, zone) => {
    const p = localParts(ms, zone);
    const wallAsUtc = Date.UTC(p.year, p.month - 1, p.day, p.hour, p.minute, p.second);
    return wallAsUtc - Math.floor(ms / 1000) * 1000;
};

/**
 * Is `zone` a time zone this runtime can format in?
 *
 * ⚠️ TRY-CONSTRUCT, NOT `Intl.supportedValuesOf('timeZone')`. That list holds
 * canonical names only, so it omits aliases that real phones report —
 * `Asia/Calcutta`, `US/Eastern`, and on some ICU builds `UTC` itself. Refusing
 * those would silently put a user in Kolkata on the UTC day.
 */
const isValidZone = (zone) => {
    if (typeof zone !== 'string' || zone.length === 0 || zone.length > MAX_ZONE_LENGTH) return false;
    if (!ZONE_CHARSET.test(zone)) return false;
    try {
        const canonical = new Intl.DateTimeFormat('en-US', { timeZone: zone }).resolvedOptions().timeZone;
        return !/^[+-]/.test(canonical);
    } catch {
        return false;
    }
};

/**
 * Build the header resolver: raw `X-Client-Timezone` value in, a usable zone
 * out — the canonical spelling when valid, `'UTC'` otherwise.
 *
 * ⚠️ UTC IS THE ANSWER FOR AN OLD BUILD, NOT AN ERROR CASE. Every app build
 * before this header existed sends nothing, and gets exactly the boundaries it
 * had before: the UTC day and the UTC month.
 *
 * ⚠️ WARNS ONCE PER DISTINCT BAD VALUE, AND THE MEMORY OF WHAT IT WARNED ABOUT
 * IS BOUNDED. An unbounded set of "already logged" values is a leak any client
 * can drive by sending a fresh string per request; clearing at the cap means a
 * client cycling values gets each one logged again, which is no more log than
 * it could produce anyway.
 */
const createZoneResolver = ({ warn = () => {}, maxRemembered = 256 } = {}) => {
    const warned = new Set();
    return (raw) => {
        if (isValidZone(raw)) {
            return new Intl.DateTimeFormat('en-US', { timeZone: raw }).resolvedOptions().timeZone;
        }
        const shown = raw === undefined || raw === null || raw === ''
            ? '(missing)'
            : JSON.stringify(String(raw).slice(0, MAX_ZONE_LENGTH + 1));
        if (!warned.has(shown)) {
            if (warned.size >= maxRemembered) warned.clear();
            warned.add(shown);
            warn(`[ratelimit] X-Client-Timezone ${shown} is not a usable zone — using UTC boundaries`);
        }
        return 'UTC';
    };
};

/**
 * The first instant whose local date in `zone` is on or after the given
 * calendar date. Month and day may overflow (month 13, day 32) and roll over
 * the way `Date.UTC` rolls them.
 *
 * ⚠️ "FIRST INSTANT OF THE DATE", NOT "00:00 ON THE DATE", and the difference
 * is real: where DST starts AT midnight (America/Santiago, America/Havana,
 * Asia/Beirut historically) 00:00 never happens — the clock goes 23:59:59 to
 * 01:00:00 — and Pacific/Apia skipped 30 December 2011 entirely. Both still
 * have a well-defined first instant of the next date, and that is the answer.
 *
 * The fast path assumes the offset at the boundary matches the offset just
 * after it and CHECKS the result against the definition — the date at t is the
 * target and the date one millisecond earlier is not. Anything that fails the
 * check (a transition sitting on the boundary) falls to a binary search over
 * a window wide enough for any offset in the database.
 */
const startOfLocalDate = (year, month, day, zone) => {
    const norm = new Date(Date.UTC(year, month - 1, day));
    const target = dateKey(norm.getUTCFullYear(), norm.getUTCMonth() + 1, norm.getUTCDate());
    const naive = norm.getTime();

    const isFirstInstant = (t) =>
        localDateKey(t, zone) >= target && localDateKey(t - 1, zone) < target;

    let t = naive - offsetAt(naive, zone);
    t = naive - offsetAt(t, zone);
    if (isFirstInstant(t)) return t;

    /* Offsets run -12..+14 today and about ±15h in historical LMT, so 30 hours
       either side of the naive instant is before and after the boundary in
       every zone. */
    let lo = naive - 30 * HOUR_MS;
    let hi = naive + 30 * HOUR_MS;
    while (hi - lo > 1) {
        const mid = Math.floor((lo + hi) / 2);
        if (localDateKey(mid, zone) >= target) hi = mid;
        else lo = mid;
    }
    return hi;
};

/**
 * The first instant of the local calendar date AFTER the one containing
 * `nowMs` — "midnight tonight", made correct on the nights midnight is not.
 * Always strictly later than `nowMs`.
 */
const nextLocalMidnight = (nowMs, zone) => {
    const p = localParts(nowMs, zone);
    return startOfLocalDate(p.year, p.month, p.day + 1, zone);
};

/** The local calendar month containing `nowMs`, as `{ start, end }` Dates. */
const localMonthWindow = (nowMs, zone) => {
    const p = localParts(nowMs, zone);
    return {
        start: new Date(startOfLocalDate(p.year, p.month, 1, zone)),
        end: new Date(startOfLocalDate(p.year, p.month + 1, 1, zone)),
    };
};

/**
 * The local month a user's monthly counts read, PINNED to the zone of the
 * first request that counted in it.
 *
 * `pin` is the user's current `{ zone, start, end }` (ms) or null. While
 * `nowMs` is before `pin.end` the pin is returned unchanged, whatever `zone`
 * this request claims; otherwise a new pin is opened on this request's zone.
 *
 * ⚠️ WITHOUT THE PIN, A ZONE HEADER BOUGHT A WHOLE EXTRA MONTH. Each count's
 * lower bound was the local month start of the zone THAT request claimed.
 * Rows made under a far-east zone just before the boundary
 * (Pacific/Kiritimati starts December at 10:00Z on 30 November) fall before a
 * far-west zone's December start (Pacific/Pago_Pago, 11:00Z on 1 December),
 * so switching east-then-west counted them in NEITHER month: a fresh full
 * allowance per boundary — six generations instead of three, sixty diet swaps
 * instead of thirty.
 *
 * Why a pin closes it: a new pin opens only on a request at or after the old
 * pin's `end`, and its `start` is at or before that request — so the only
 * instants no pin covers are ones with no request in them, and no request
 * means no row. Rows still landing in such a gap are the few seconds of
 * `ai_usage` flush lag at the hand-over. Switching the other way makes the
 * two months OVERLAP, which double-counts against the client, not for it.
 *
 * The cost is to a traveller: a user who changes zone mid-month keeps their
 * first zone's month boundary until that month ends.
 */
const pinMonth = (pin, nowMs, zone) => {
    if (pin && nowMs < pin.end) return pin;
    const { start, end } = localMonthWindow(nowMs, zone);
    return { zone, start: start.getTime(), end: end.getTime() };
};

/**
 * Which of two stacked allowances the client should be shown: the one with
 * fewer left.
 *
 * `inner` is the short window (the day or hour ceiling) and `outer` the month,
 * or null when the month count could not be read. Each is any object carrying
 * a numeric `remaining`; the chosen object is returned as-is.
 *
 * ⚠️ A TIE GOES TO THE MONTH, because the month is checked FIRST on the next
 * request. With three left in both, the request that finds none is refused by
 * the month, so the month is the window that is actually binding and the one
 * whose reset date the user needs.
 */
const pickBinding = (inner, outer) => {
    if (!outer) return inner;
    return outer.remaining <= inner.remaining ? outer : inner;
};

module.exports = {
    MAX_ZONE_LENGTH,
    isValidZone,
    createZoneResolver,
    localParts,
    startOfLocalDate,
    nextLocalMidnight,
    localMonthWindow,
    pinMonth,
    pickBinding,
};
