'use strict';

/* Run with `npm test`. Every expectation is an absolute UTC instant, so the
   suite must pass identically under any process TZ — run it under several
   (see package.json) to prove the server's own zone never leaks in. */

const test = require('node:test');
const assert = require('node:assert/strict');
const {
    isValidZone,
    createZoneResolver,
    startOfLocalDate,
    nextLocalMidnight,
    localMonthWindow,
    pinMonth,
    pickBinding,
} = require('./limitWindows');

const at = (iso) => Date.parse(iso);
const iso = (ms) => new Date(ms).toISOString();

test('zone validation accepts canonical names and the aliases phones report', () => {
    for (const z of ['UTC', 'America/Denver', 'Asia/Kathmandu', 'Asia/Calcutta', 'US/Eastern',
        'Etc/GMT+5', 'Pacific/Kiritimati', 'America/Argentina/Buenos_Aires', 'utc']) {
        assert.equal(isValidZone(z), true, z);
    }
});

test('zone validation rejects junk before and after the charset gate', () => {
    for (const z of [undefined, null, '', 42, {}, 'Not/AZone', 'America/Denver, UTC',
        'America/Denver ', '+05:30', '../../etc/passwd', 'A'.repeat(65), 'Europe/London\n']) {
        assert.equal(isValidZone(z), false, JSON.stringify(z));
    }
});

test('offset zones are refused, though ICU itself would accept them', () => {
    /* The premise: if ICU stopped accepting these the test below would pass by
       construction, so prove it still does. */
    assert.equal(new Intl.DateTimeFormat('en-US', { timeZone: '+0424' }).resolvedOptions().timeZone, '+04:24');
    for (const z of ['+0424', '+0530', '-2300', '+2359', '-2359', '+1500', '+05:30', '-0000']) {
        assert.equal(isValidZone(z), false, z);
    }
    const warnings = [];
    const resolve = createZoneResolver({ warn: (m) => warnings.push(m) });
    assert.equal(resolve('+2359'), 'UTC');
    assert.equal(warnings.length, 1);
    /* Lettered fixed-offset names still pass — they are whole hours, -12..+14. */
    for (const z of ['Etc/GMT+12', 'Etc/GMT-14', 'EST5EDT', 'GMT']) {
        assert.equal(isValidZone(z), true, z);
    }
});

test('resolver returns the canonical zone, UTC otherwise, and warns once per bad value', () => {
    const warnings = [];
    const resolve = createZoneResolver({ warn: (m) => warnings.push(m), maxRemembered: 3 });
    assert.equal(resolve('utc'), 'UTC');
    assert.equal(resolve('America/Denver'), 'America/Denver');
    assert.equal(resolve(undefined), 'UTC');
    assert.equal(resolve(undefined), 'UTC');
    assert.equal(resolve(''), 'UTC');
    assert.equal(resolve('Mars/Olympus'), 'UTC');
    assert.equal(resolve('Mars/Olympus'), 'UTC');
    assert.equal(warnings.length, 2, warnings.join('\n'));

    /* Bounded: past the cap the memory clears and a repeat warns again. */
    resolve('a/b'); resolve('c/d'); resolve('e/f');
    resolve('Mars/Olympus');
    assert.equal(warnings.length, 6);
});

test('nextLocalMidnight in fixed and fractional offsets', () => {
    const noon = at('2026-06-15T12:00:00Z');
    assert.equal(iso(nextLocalMidnight(noon, 'UTC')), '2026-06-16T00:00:00.000Z');
    /* +05:45 — local 17:45 on the 15th. */
    assert.equal(iso(nextLocalMidnight(noon, 'Asia/Kathmandu')), '2026-06-15T18:15:00.000Z');
    /* +14 — already 02:00 on the 16th locally. */
    assert.equal(iso(nextLocalMidnight(noon, 'Pacific/Kiritimati')), '2026-06-16T10:00:00.000Z');
    /* -11 — still 01:00 on the 15th locally. */
    assert.equal(iso(nextLocalMidnight(noon, 'Pacific/Pago_Pago')), '2026-06-16T11:00:00.000Z');
    /* Alias resolves to the same boundary as its canonical name (+05:30). */
    assert.equal(iso(nextLocalMidnight(noon, 'Asia/Calcutta')), '2026-06-15T18:30:00.000Z');
});

test('nextLocalMidnight one millisecond before and at a boundary', () => {
    const mid = at('2026-06-16T00:00:00Z');
    assert.equal(nextLocalMidnight(mid - 1, 'UTC'), mid);
    assert.equal(iso(nextLocalMidnight(mid, 'UTC')), '2026-06-17T00:00:00.000Z');
});

test('America/Denver across both DST transitions', () => {
    /* 8 March 2026: 02:00 MST -> 03:00 MDT, a 23-hour day. */
    assert.equal(iso(nextLocalMidnight(at('2026-03-07T19:00:00Z'), 'America/Denver')), '2026-03-08T07:00:00.000Z');
    assert.equal(iso(nextLocalMidnight(at('2026-03-08T19:00:00Z'), 'America/Denver')), '2026-03-09T06:00:00.000Z');
    /* 1 November 2026: 02:00 MDT -> 01:00 MST, a 25-hour day. */
    assert.equal(iso(nextLocalMidnight(at('2026-10-31T18:00:00Z'), 'America/Denver')), '2026-11-01T06:00:00.000Z');
    assert.equal(iso(nextLocalMidnight(at('2026-11-01T18:00:00Z'), 'America/Denver')), '2026-11-02T07:00:00.000Z');
    /* Inside the repeated 01:00 hour, the next midnight is still the 2nd. */
    assert.equal(iso(nextLocalMidnight(at('2026-11-01T08:30:00Z'), 'America/Denver')), '2026-11-02T07:00:00.000Z');
});

test('America/Santiago, where DST changes AT midnight', () => {
    /* 6 Sept 2026: 24:00 Saturday (-04) jumps to 01:00 Sunday (-03). Sunday
       00:00 never exists; the first instant of the 6th is 01:00 -03. */
    assert.equal(iso(nextLocalMidnight(at('2026-09-05T16:00:00Z'), 'America/Santiago')), '2026-09-06T04:00:00.000Z');
    /* 5 April 2026: 24:00 Saturday (-03) falls back to 23:00 Saturday (-04).
       Saturday runs an extra hour; Sunday starts at 00:00 -04. */
    assert.equal(iso(nextLocalMidnight(at('2026-04-04T15:00:00Z'), 'America/Santiago')), '2026-04-05T04:00:00.000Z');
    /* ...including from inside the repeated hour. */
    assert.equal(iso(nextLocalMidnight(at('2026-04-05T03:30:00Z'), 'America/Santiago')), '2026-04-05T04:00:00.000Z');
});

test('a calendar date that never happened resolves to the first one that did', () => {
    /* Pacific/Apia skipped 30 December 2011 crossing from -10 to +14. */
    assert.equal(iso(startOfLocalDate(2011, 12, 30, 'Pacific/Apia')), '2011-12-30T10:00:00.000Z');
    assert.equal(iso(nextLocalMidnight(at('2011-12-29T22:00:00Z'), 'Pacific/Apia')), '2011-12-30T10:00:00.000Z');
});

test('local month window, including where it differs from the UTC month', () => {
    const den = localMonthWindow(at('2026-03-15T12:00:00Z'), 'America/Denver');
    assert.equal(den.start.toISOString(), '2026-03-01T07:00:00.000Z');
    assert.equal(den.end.toISOString(), '2026-04-01T06:00:00.000Z');

    /* 20:00Z on 28 Feb is already 1 March 01:45 in Kathmandu. */
    const ktm = localMonthWindow(at('2026-02-28T20:00:00Z'), 'Asia/Kathmandu');
    assert.equal(ktm.start.toISOString(), '2026-02-28T18:15:00.000Z');
    assert.equal(ktm.end.toISOString(), '2026-03-31T18:15:00.000Z');

    /* 05:00Z on 1 Jan is still 31 Dec in Pago Pago: December's window, and
       the month rollover crosses the year. */
    const ppg = localMonthWindow(at('2027-01-01T05:00:00Z'), 'Pacific/Pago_Pago');
    assert.equal(ppg.start.toISOString(), '2026-12-01T11:00:00.000Z');
    assert.equal(ppg.end.toISOString(), '2027-01-01T11:00:00.000Z');

    const kir = localMonthWindow(at('2026-12-31T12:00:00Z'), 'Pacific/Kiritimati');
    assert.equal(kir.start.toISOString(), '2026-12-31T10:00:00.000Z');
    assert.equal(kir.end.toISOString(), '2027-01-31T10:00:00.000Z');

    const utc = localMonthWindow(at('2026-12-31T23:59:59.999Z'), 'UTC');
    assert.equal(utc.start.toISOString(), '2026-12-01T00:00:00.000Z');
    assert.equal(utc.end.toISOString(), '2027-01-01T00:00:00.000Z');
});

test('pinMonth holds the first zone until its month ends, then re-pins', () => {
    /* Pinned in Kiritimati on 30 Nov 12:00Z — already December there. */
    const kir = pinMonth(null, at('2026-11-30T12:00:00Z'), 'Pacific/Kiritimati');
    assert.equal(iso(kir.start), '2026-11-30T10:00:00.000Z');
    assert.equal(iso(kir.end), '2026-12-31T10:00:00.000Z');
    assert.equal(kir.zone, 'Pacific/Kiritimati');

    /* A far-west header next day cannot move the start past the rows made
       since 10:00Z on the 30th — the hole the pin exists to close. */
    const later = pinMonth(kir, at('2026-12-01T13:00:00Z'), 'Pacific/Pago_Pago');
    assert.equal(later, kir);
    assert.equal(pinMonth(kir, kir.end - 1, 'UTC'), kir);

    /* At the pin's end a new one opens on the request's zone, starting no
       later than the request itself. */
    const now = kir.end;
    const ppg = pinMonth(kir, now, 'Pacific/Pago_Pago');
    assert.notEqual(ppg, kir);
    assert.equal(ppg.zone, 'Pacific/Pago_Pago');
    assert.ok(ppg.start <= now);
    assert.equal(iso(ppg.start), '2026-12-01T11:00:00.000Z');
    assert.equal(iso(ppg.end), '2027-01-01T11:00:00.000Z');
});

test('pickBinding shows whichever allowance has fewer left, tie to the month', () => {
    const day = (remaining) => ({ window: 'day', remaining });
    const month = (remaining) => ({ window: 'month', remaining });
    assert.equal(pickBinding(day(7), month(20)).window, 'day');
    assert.equal(pickBinding(day(7), month(2)).window, 'month');
    assert.equal(pickBinding(day(3), month(3)).window, 'month');
    assert.equal(pickBinding(day(0), month(5)).window, 'day');
    assert.equal(pickBinding(day(4), null).window, 'day');
    const chosen = month(1);
    assert.equal(pickBinding(day(9), chosen), chosen);
});
