import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  NetatmoBridge,
  PollFailureTracker,
  alarmThreshold,
  createPlugin,
  nextBackfillWindow,
  parseRainHours,
  rainToday,
  recentReadStart,
  rollingRain24h,
  rolling24h,
} from "./index.js";

// ============================================================
// PollFailureTracker (issue #2)
// ============================================================

describe("PollFailureTracker", () => {
  it("raises only when the threshold is reached, once", () => {
    const tracker = new PollFailureTracker(3);
    expect(tracker.recordFailure()).toBe(null);
    expect(tracker.recordFailure()).toBe(null);
    expect(tracker.recordFailure()).toBe("raise");
    expect(tracker.recordFailure()).toBe(null); // already raised
    expect(tracker.consecutiveFailures).toBe(4);
  });

  it("resolves on the first success after a raise", () => {
    const tracker = new PollFailureTracker(2);
    tracker.recordFailure();
    tracker.recordFailure();
    expect(tracker.recordSuccess()).toBe("resolve");
    expect(tracker.consecutiveFailures).toBe(0);
  });

  it("success without a prior raise resolves nothing and resets the count", () => {
    const tracker = new PollFailureTracker(3);
    tracker.recordFailure();
    tracker.recordFailure();
    expect(tracker.recordSuccess()).toBe(null);
    // Counter restarted: threshold is consecutive, not cumulative.
    expect(tracker.recordFailure()).toBe(null);
    expect(tracker.recordFailure()).toBe(null);
    expect(tracker.recordFailure()).toBe("raise");
  });

  it("can raise again after a resolve", () => {
    const tracker = new PollFailureTracker(2);
    tracker.recordFailure();
    expect(tracker.recordFailure()).toBe("raise");
    expect(tracker.recordSuccess()).toBe("resolve");
    tracker.recordFailure();
    expect(tracker.recordFailure()).toBe("raise");
  });
});

// ============================================================
// NetatmoBridge — 401/403 re-refresh and retry (issue #2)
// ============================================================

const silentLogger = {
  info: () => {},
  warn: () => {},
  error: () => {},
  debug: () => {},
} as never;

function tokenResponse(suffix: string) {
  return new Response(
    JSON.stringify({
      access_token: `access-${suffix}`,
      refresh_token: `refresh-${suffix}`,
      expires_in: 10800,
    }),
    { status: 200 },
  );
}

function stationsResponse() {
  return new Response(JSON.stringify({ body: { devices: [] }, status: "ok" }), { status: 200 });
}

describe("NetatmoBridge apiGet", () => {
  let tmpDir: string;
  let fetchMock: ReturnType<typeof vi.fn>;

  beforeEach(() => {
    tmpDir = mkdtempSync(join(tmpdir(), "netatmo-test-"));
    fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    rmSync(tmpDir, { recursive: true, force: true });
  });

  function buildBridge(): NetatmoBridge {
    return new NetatmoBridge(
      "cid",
      "csecret",
      "refresh-initial",
      silentLogger,
      join(tmpDir, "tokens.json"),
    );
  }

  it("re-refreshes and retries once when the API returns 403", async () => {
    const bridge = buildBridge();

    // authenticate(): POST /oauth2/token
    fetchMock.mockResolvedValueOnce(tokenResponse("t1"));
    await bridge.authenticate();

    // getStationsData(): GET 403 → POST refresh → GET 200
    fetchMock
      .mockResolvedValueOnce(new Response("Invalid access token", { status: 403 }))
      .mockResolvedValueOnce(tokenResponse("t2"))
      .mockResolvedValueOnce(stationsResponse());

    const data = await bridge.getStationsData();
    expect(data.body.devices).toEqual([]);

    const calls = fetchMock.mock.calls.map((c) => [c[0], (c[1] as RequestInit).method]);
    expect(calls).toEqual([
      ["https://api.netatmo.com/oauth2/token", "POST"],
      ["https://api.netatmo.com/api/getstationsdata", "GET"],
      ["https://api.netatmo.com/oauth2/token", "POST"],
      ["https://api.netatmo.com/api/getstationsdata", "GET"],
    ]);

    // The retried GET must carry the re-refreshed token.
    const lastHeaders = (fetchMock.mock.calls[3][1] as RequestInit).headers as Record<
      string,
      string
    >;
    expect(lastHeaders.Authorization).toBe("Bearer access-t2");

    bridge.disconnect();
  });

  it("does not retry more than once — a second 403 propagates", async () => {
    const bridge = buildBridge();

    fetchMock.mockResolvedValueOnce(tokenResponse("t1"));
    await bridge.authenticate();

    fetchMock
      .mockResolvedValueOnce(new Response("Invalid access token", { status: 403 }))
      .mockResolvedValueOnce(tokenResponse("t2"))
      .mockResolvedValueOnce(new Response("Invalid access token", { status: 403 }));

    await expect(bridge.getStationsData()).rejects.toThrow(/failed \(403\)/);
    expect(fetchMock.mock.calls.length).toBe(4);

    bridge.disconnect();
  });

  it.each([
    ["403 with code 26", () => new Response(JSON.stringify({ error: { code: 26 } }), { status: 403 }), 15],
    ["429 with a delay", () => new Response("{}", { status: 429, headers: { "Retry-After": "240" } }), 4],
    ["429 without one", () => new Response("busy", { status: 429 }), 1],
  ])("pauses the calls on the call limit, without renewing the token (%s)", async (_name, answer, minutes) => {
    const bridge = buildBridge();
    fetchMock.mockResolvedValueOnce(tokenResponse("t1"));
    await bridge.authenticate();
    fetchMock.mockResolvedValueOnce(answer());
    const message = `call limit is reached, next try in ${minutes} min`;
    await expect(bridge.getStationsData()).rejects.toThrow(message);
    await expect(bridge.getStationsData()).rejects.toThrow(message);
    // authenticate POST + the refused GET: no token renewal, no second GET
    expect(fetchMock.mock.calls.length).toBe(2);
    bridge.disconnect();
  });

  it("propagates a failed forced re-refresh (revoked grant)", async () => {
    const bridge = buildBridge();

    fetchMock.mockResolvedValueOnce(tokenResponse("t1"));
    await bridge.authenticate();

    fetchMock
      .mockResolvedValueOnce(new Response("Invalid access token", { status: 403 }))
      .mockResolvedValueOnce(new Response("invalid_grant", { status: 400 }));

    await expect(bridge.getStationsData()).rejects.toThrow(/Token refresh failed \(400\)/);

    bridge.disconnect();
  });

  it("plain non-auth errors do not trigger a re-refresh", async () => {
    const bridge = buildBridge();

    fetchMock.mockResolvedValueOnce(tokenResponse("t1"));
    await bridge.authenticate();

    fetchMock.mockResolvedValueOnce(new Response("server error", { status: 500 }));

    await expect(bridge.getStationsData()).rejects.toThrow(/failed \(500\)/);
    // authenticate POST + single GET, no extra refresh
    expect(fetchMock.mock.calls.length).toBe(2);

    bridge.disconnect();
  });
});

// ============================================================
// Hourly rain (Sowel per-hour contract, sowel#1036)
// ============================================================

const H = 3600;
/** 2026-10-10 10:20:00 UTC; the current hour starts at 10:00. */
const NOW_S = Date.UTC(2026, 9, 10, 10, 20) / 1000;
const CURRENT_HOUR = Date.UTC(2026, 9, 10, 10) / 1000;

describe("parseRainHours", () => {
  it("floors Netatmo's mid-hour stamps to the hour start, oldest first", () => {
    const body = {
      [String(CURRENT_HOUR - H + 1800)]: [0.4],
      [String(CURRENT_HOUR - 2 * H + 1800)]: [1.2],
    };
    expect(parseRainHours(body)).toEqual([
      { hourStart: CURRENT_HOUR - 2 * H, mm: 1.2 },
      { hourStart: CURRENT_HOUR - H, mm: 0.4 },
    ]);
  });

  it("keeps an exact hour stamp on its hour (real_time)", () => {
    expect(parseRainHours({ [String(CURRENT_HOUR)]: [0.1] })).toEqual([
      { hourStart: CURRENT_HOUR, mm: 0.1 },
    ]);
  });

  it("skips hours without a value and anything malformed", () => {
    expect(
      parseRainHours({ [String(CURRENT_HOUR)]: [null], x: [1], [String(CURRENT_HOUR - H)]: "1" }),
    ).toEqual([]);
    expect(parseRainHours(null)).toEqual([]);
    expect(parseRainHours([])).toEqual([]);
  });
});

describe("nextBackfillWindow", () => {
  it("starts with the 1000 hours before the recent hours", () => {
    const recentStart = CURRENT_HOUR - 23 * H;
    expect(nextBackfillWindow(NOW_S, null)).toEqual({
      begin: recentStart - 1000 * H,
      end: recentStart + 1800,
    });
  });

  it("continues before the oldest hour already backfilled", () => {
    const oldest = CURRENT_HOUR - 30 * 86_400;
    expect(nextBackfillWindow(NOW_S, oldest)).toEqual({
      begin: oldest - 1000 * H,
      end: oldest + 1800,
    });
  });

  it("stops at 364 days, clamping the last step", () => {
    const limit = CURRENT_HOUR - 364 * 86_400;
    expect(nextBackfillWindow(NOW_S, limit + 10 * H)).toEqual({
      begin: limit,
      end: limit + 10 * H + 1800,
    });
    expect(nextBackfillWindow(NOW_S, limit)).toBeNull();
  });

  it("covers a year in 9 steps, each reaching half an hour into the previous one", () => {
    let to: number | null = null;
    let steps = 0;
    let previousBegin = Infinity;
    for (let w = nextBackfillWindow(NOW_S, to); w; w = nextBackfillWindow(NOW_S, to)) {
      expect(w.end).toBe((previousBegin === Infinity ? CURRENT_HOUR - 23 * H : previousBegin) + 1800);
      previousBegin = w.begin;
      to = w.begin;
      steps++;
    }
    expect(steps).toBe(9);
  });
});

describe("rolling24h", () => {
  it("sums the current hour and the 23 before it", () => {
    const hours = [
      { hourStart: CURRENT_HOUR - 24 * H, mm: 5 }, // 24 h ago: out
      { hourStart: CURRENT_HOUR - 23 * H, mm: 1.1 },
      { hourStart: CURRENT_HOUR - H, mm: 0.202 },
      { hourStart: CURRENT_HOUR, mm: 0.101 },
    ];
    expect(rolling24h(hours, NOW_S)).toBe(1.403);
  });

  it("does not drop to 0 at midnight after rain in the evening", () => {
    // 00:20 local in Paris (22:20 UTC, CEST): the evening's rain still counts.
    const now = Date.UTC(2026, 9, 9, 22, 20) / 1000;
    const evening = Date.UTC(2026, 9, 9, 18) / 1000;
    expect(rolling24h([{ hourStart: evening, mm: 3.2 }], now)).toBe(3.2);
  });

  it("is 0 without any hour", () => {
    expect(rolling24h([], NOW_S)).toBe(0);
  });
});

describe("rainToday", () => {
  const PARIS = "Europe/Paris";
  it("passes Netatmo's since-midnight total through", () => {
    expect(rainToday({ sum_rain_24: 4.2, time_utc: NOW_S - 300 }, NOW_S, PARIS)).toBe(4.2);
  });

  it("is 0 when the dashboard was captured before the station's midnight", () => {
    // 00:03 in Paris (22:03 UTC, CEST), dashboard from 23:55 the day before
    const now = Date.UTC(2026, 9, 9, 22, 3) / 1000;
    expect(rainToday({ sum_rain_24: 8.2, time_utc: now - 8 * 60 }, now, PARIS)).toBe(0);
  });

  it("is undefined without a value", () => {
    expect(rainToday({}, NOW_S, PARIS)).toBeUndefined();
  });
});

describe("rollingRain24h", () => {
  it("never reads below rain the dashboard already counted in the window", () => {
    expect(rollingRain24h([], NOW_S, [8.2, 3.1])).toBe(8.2);
    expect(rollingRain24h([{ hourStart: CURRENT_HOUR, mm: 9 }], NOW_S, [8.2, undefined])).toBe(9);
  });
});

describe("recentReadStart", () => {
  it("reads the rolling 24 hours in steady state", () => {
    expect(recentReadStart(NOW_S, null)).toBe(CURRENT_HOUR - 23 * H);
    expect(recentReadStart(NOW_S, CURRENT_HOUR)).toBe(CURRENT_HOUR - 23 * H);
  });

  it("catches up from the newest hour already read after an outage", () => {
    expect(recentReadStart(NOW_S, CURRENT_HOUR - 40 * H)).toBe(CURRENT_HOUR - 40 * H);
  });

  it("never reaches further back than 1000 hours", () => {
    expect(recentReadStart(NOW_S, CURRENT_HOUR - 5000 * H)).toBe(CURRENT_HOUR - 1000 * H);
  });
});

describe("Netatmo Weather plugin — hourly rain", () => {
  let tmpDir: string;
  let fetchMock: ReturnType<typeof vi.fn>;
  const settings = new Map<string, string>();
  const updates: Array<{ device: string; payload: Record<string, unknown>; ts?: number }> = [];
  const statuses: Array<{ device: string; status: string }> = [];
  const discovered: Array<{ friendlyName: string; data: Array<{ key: string; category: string; unit?: string }> }> = [];

  const rainModule = {
    _id: "05:00:00:00:00:01",
    type: "NAModule3",
    module_name: "Pluviomètre",
    firmware: 1,
    rf_status: 60,
    battery_percent: 80,
    dashboard_data: { Rain: 0.101, sum_rain_1: 0.3, sum_rain_24: 2.1, time_utc: NOW_S - 300 },
  };
  const station = {
    _id: "70:ee:50:00:00:01",
    type: "NAMain",
    station_name: "Maison",
    module_name: "Salon",
    firmware: 1,
    wifi_status: 50,
    dashboard_data: { Temperature: 20 },
    modules: [rainModule],
  };

  function measure(hours: Record<number, number>) {
    const body = Object.fromEntries(
      Object.entries(hours).map(([start, mm]) => [String(Number(start) + 1800), [mm]]),
    );
    return new Response(JSON.stringify({ body, status: "ok" }), { status: 200 });
  }

  beforeEach(() => {
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(NOW_S * 1000);
    tmpDir = mkdtempSync(join(tmpdir(), "netatmo-plugin-test-"));
    settings.clear();
    updates.length = 0;
    statuses.length = 0;
    discovered.length = 0;
    settings.set("integration.netatmo_weather.client_id", "cid");
    settings.set("integration.netatmo_weather.client_secret", "secret");
    settings.set("integration.netatmo_weather.refresh_token", "refresh");
    fetchMock = vi.fn(async (url: string) => {
      if (url.includes("/oauth2/token")) return tokenResponse("t");
      if (url.includes("/api/getstationsdata")) {
        return new Response(JSON.stringify({ body: { devices: [station] }, status: "ok" }), {
          status: 200,
        });
      }
      const q = new URL(url).searchParams;
      if (q.get("date_end")) return measure({ [CURRENT_HOUR - 30 * H]: 5.5 }); // backfill step
      return measure({ [CURRENT_HOUR - 2 * H]: 1.2, [CURRENT_HOUR - H]: 0.4, [CURRENT_HOUR]: 0.1 });
    });
    vi.stubGlobal("fetch", fetchMock);
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    vi.useRealTimers();
    rmSync(tmpDir, { recursive: true, force: true });
  });

  function plugin() {
    return createPlugin({
      logger: { ...(silentLogger as object), child: () => silentLogger } as never,
      eventBus: { emit: () => {} },
      settingsManager: {
        get: (k: string) => settings.get(k),
        set: (k: string, v: string) => void settings.set(k, v),
      },
      deviceManager: {
        upsertFromDiscovery: (_i: string, _s: string, d: (typeof discovered)[number]) =>
          void discovered.push(d),
        updateDeviceData: (_i: string, device: string, payload: Record<string, unknown>, ts?: number) =>
          void updates.push({ device, payload, ts }),
        updateDeviceStatus: (_i: string, device: string, status: string) =>
          void statuses.push({ device, status }),
        migrateIntegrationId: () => 0,
      },
      pluginDir: join(tmpDir, "plugins", "netatmo_weather"),
    });
  }

  it("keeps polling when an unreachable station has no dashboard_data, and marks it offline", async () => {
    const { dashboard_data: _omit, ...unreachable } = station;
    const mods = [
      { ...rainModule, reachable: false },
      { ...rainModule, _id: "05:00:00:00:00:02", module_name: "Ext", dashboard_data: undefined },
      { ...rainModule, module_name: "Jardin" },
    ];
    fetchMock.mockImplementation(async (url: string) =>
      url.includes("/oauth2/token")
        ? tokenResponse("t")
        : new Response(
            JSON.stringify({ body: { devices: [{ ...unreachable, reachable: false, modules: mods }] }, status: "ok" }),
            { status: 200 },
          ),
    );
    const p = plugin();
    await p.start();
    await p.stop();
    expect(statuses).toEqual(
      expect.arrayContaining([
        { device: "Salon", status: "offline" },
        { device: "Pluviomètre", status: "offline" },
        { device: "Ext", status: "offline" },
      ]),
    );
    // A write flips them back online: only the rain gauges get one, their rolling
    // total. The reachable module is still processed.
    const away = updates.filter((u) => u.device !== "Jardin");
    expect(away.map((u) => u.device)).toEqual(["Pluviomètre", "Ext"]);
    expect(away.every((u) => Object.keys(u.payload).join() === "sum_rain_24")).toBe(true);
    expect(updates.some((u) => u.device === "Jardin")).toBe(true);
  });

  describe("unreachable rain gauge", () => {
    let away: boolean;
    let measureFails: boolean;
    let log: string[];

    beforeEach(() => {
      away = false;
      measureFails = false;
      log = [];
      const base = fetchMock.getMockImplementation()!;
      fetchMock.mockImplementation(async (url: string) => {
        if (url.includes("/api/getstationsdata")) {
          const { dashboard_data: _omit, ...bare } = rainModule;
          const mod = away ? { ...bare, reachable: false } : rainModule;
          return new Response(
            JSON.stringify({ body: { devices: [{ ...station, modules: [mod] }] }, status: "ok" }),
            { status: 200 },
          );
        }
        if (measureFails && url.includes("/api/getmeasure")) throw new Error("network down");
        return base(url);
      });
      vi.spyOn(updates, "push").mockImplementation((u) => {
        if (u.device === "Pluviomètre") log.push(`rain24=${String(u.payload.sum_rain_24)}`);
        return 0;
      });
      vi.spyOn(statuses, "push").mockImplementation((s) => {
        log.push(s.status);
        return 0;
      });
    });
    afterEach(() => vi.restoreAllMocks());

    const pollAt = async (p: ReturnType<typeof plugin>, hours: number) => {
      vi.setSystemTime((NOW_S + hours * H) * 1000);
      log.length = 0;
      await p.refresh();
      return [...log];
    };

    it("lets sum_rain_24 age out, writes it only when it changes, and ends offline", async () => {
      const p = plugin();
      await p.start();
      away = true;
      const first = await pollAt(p, 1);
      expect(first[first.length - 1]).toBe("offline");
      expect(await pollAt(p, 2)).toEqual(["offline"]); // unchanged: no write
      expect(await pollAt(p, 30)).toEqual(["rain24=0", "offline"]);
      expect(await pollAt(p, 31)).toEqual(["offline"]);
      await p.stop();
    });

    it("ages out from the known hours when the hourly read fails", async () => {
      const p = plugin();
      await p.start();
      away = true;
      measureFails = true;
      expect(await pollAt(p, 30)).toEqual(["rain24=0", "offline"]);
      await p.stop();
    });

    it("invents no total when nothing is known and the read fails", async () => {
      away = true;
      measureFails = true;
      const p = plugin();
      await p.start();
      expect(log).toEqual(["offline"]);
      await p.stop();
    });
  });

  it("does not mark reachable devices offline", async () => {
    const p = plugin();
    await p.start();
    await p.stop();
    expect(statuses).toEqual([]);
  });

  const rainUpdates = () => updates.filter((u) => "rain" in u.payload);

  it("no longer publishes the dashboard's 5-minute Rain", async () => {
    const p = plugin();
    await p.start();
    await p.stop();
    const live = updates.find((u) => u.device === "Pluviomètre" && u.ts === undefined);
    expect(live?.payload).not.toHaveProperty("rain");
  });

  it("publishes Netatmo's sum_rain_24 as rain_today, never as sum_rain_24 (#1037)", async () => {
    const p = plugin();
    await p.start();
    await p.stop();
    const live = updates.find((u) => u.device === "Pluviomètre" && u.ts === undefined);
    expect(live?.payload).toEqual({ sum_rain_1: 0.3, rain_today: 2.1, battery: 80 });
  });

  it("publishes sum_rain_24 as the sum of the hourly totals of the last 24 hours (#1037)", async () => {
    settings.set(SETTING("rain_backfill"), String(CURRENT_HOUR - 364 * 86_400));
    routes(() =>
      measure({
        [CURRENT_HOUR - 30 * H]: 9, // read after an outage, older than 24 h: not counted
        [CURRENT_HOUR - 23 * H]: 1.5, // first hour of the window
        [CURRENT_HOUR - 2 * H]: 0.4,
        [CURRENT_HOUR]: 0.1, // current hour so far
      }),
    );
    settings.set(SETTING("rain_synced_to"), String(CURRENT_HOUR - 31 * H));
    const p = plugin();
    await p.start();
    await p.stop();
    const rolling = updates.filter((u) => "sum_rain_24" in u.payload);
    // 1.5 + 0.4 + 0.1 = 2, floored by the dashboard's rain today (2.1)
    expect(rolling).toEqual([{ device: "Pluviomètre", payload: { sum_rain_24: 2.1 }, ts: undefined }]);
    expect(measureQueries()[0].get("date_begin")).toBe(String(CURRENT_HOUR - 31 * H));
  });

  it("declares rain_today next to sum_rain_24 on the rain module (#1037)", async () => {
    const p = plugin();
    await p.start();
    await p.stop();
    const rainGauge = discovered.find((d) => d.friendlyName === "Pluviomètre");
    expect(rainGauge?.data.map((d) => d.key)).toEqual(
      expect.arrayContaining(["rain", "sum_rain_1", "sum_rain_24", "rain_today"]),
    );
    expect(rainGauge?.data.find((d) => d.key === "rain_today")).toMatchObject({
      category: "rain",
      unit: "mm",
    });
  });

  it("publishes Netatmo's hourly totals stamped at the hour start, newest last", async () => {
    const p = plugin();
    await p.start();
    await p.stop();
    expect(rainUpdates()).toEqual([
      { device: "Pluviomètre", payload: { rain: 5.5 }, ts: CURRENT_HOUR - 30 * H },
      { device: "Pluviomètre", payload: { rain: 1.2 }, ts: CURRENT_HOUR - 2 * H },
      { device: "Pluviomètre", payload: { rain: 0.4 }, ts: CURRENT_HOUR - H },
      { device: "Pluviomètre", payload: { rain: 0.1 }, ts: CURRENT_HOUR },
    ]);
    const measureCalls = fetchMock.mock.calls
      .map((c) => String(c[0]))
      .filter((u) => u.includes("/api/getmeasure"))
      .map((u) => new URL(u).searchParams);
    expect(measureCalls).toHaveLength(2);
    for (const q of measureCalls) {
      expect(q.get("device_id")).toBe(station._id);
      expect(q.get("module_id")).toBe(rainModule._id);
      expect(q.get("scale")).toBe("1hour");
      expect(q.get("type")).toBe("sum_rain");
    }
  });

  it("records the backfill progress and resumes from it", async () => {
    const p = plugin();
    await p.start();
    const first = Number(settings.get(`integration.netatmo_weather.rain_backfill.${rainModule._id}`));
    expect(first).toBe(CURRENT_HOUR - 23 * H - 1000 * H);
    await p.refresh!();
    await p.stop();
    expect(Number(settings.get(`integration.netatmo_weather.rain_backfill.${rainModule._id}`))).toBe(
      first - 1000 * H,
    );
  });

  it("resends only changed recent hours on the next poll, always ending on the newest", async () => {
    settings.set(
      `integration.netatmo_weather.rain_backfill.${rainModule._id}`,
      String(CURRENT_HOUR - 364 * 86_400),
    );
    const p = plugin();
    await p.start();
    updates.length = 0;
    await p.refresh!();
    await p.stop();
    expect(rainUpdates()).toEqual([{ device: "Pluviomètre", payload: { rain: 0.1 }, ts: CURRENT_HOUR }]);
  });

  it("keeps polling the other readings when the rain fetch fails", async () => {
    fetchMock.mockImplementation(async (url: string) => {
      if (url.includes("/oauth2/token")) return tokenResponse("t");
      if (url.includes("/api/getstationsdata")) {
        return new Response(JSON.stringify({ body: { devices: [station] }, status: "ok" }), {
          status: 200,
        });
      }
      return new Response("boom", { status: 500 });
    });
    const p = plugin();
    await p.start();
    expect(p.getStatus()).toBe("connected");
    await p.stop();
    expect(rainUpdates()).toHaveLength(0);
    expect(updates.some((u) => u.device === "Pluviomètre")).toBe(true);
  });

  describe("number of calls", () => {
    const MIN = 60_000;
    const apiCalls = () => fetchMock.mock.calls.filter((c) => String(c[0]).includes("/api/")).length;
    const settle = () => new Promise<void>((resolve) => setImmediate(resolve));
    const pass = async (minutes: number) => {
      for (let i = 0; i < minutes; i++) {
        await vi.advanceTimersByTimeAsync(MIN);
        await settle();
      }
    };

    beforeEach(() => {
      vi.useFakeTimers({
        toFake: ["setTimeout", "clearTimeout", "setInterval", "clearInterval", "Date"],
      });
      vi.setSystemTime(NOW_S * 1000);
      settings.set(SETTING("rain_backfill"), String(CURRENT_HOUR - 364 * 86_400)); // done
    });

    it.each([
      ["by default", undefined, 12],
      ["with 300 s saved earlier", "300", 18],
      ["with less than the minimum", "60", 18],
    ])("in an hour, with a rain gauge (%s)", async (_name, interval, expected) => {
      if (interval) settings.set("integration.netatmo_weather.polling_interval", interval);
      const p = plugin();
      await p.start();
      fetchMock.mockClear();
      await pass(60);
      await p.stop();
      expect(apiCalls()).toBe(expected);
    });

    it("stops for 15 minutes at the limit, then goes on", async () => {
      const p = plugin();
      await p.start();
      const normal = fetchMock.getMockImplementation()!;
      fetchMock.mockImplementation(async () => new Response(JSON.stringify({ error: { code: 26 } }), { status: 403 }));
      fetchMock.mockClear();
      await pass(10);
      expect(apiCalls()).toBe(1);
      fetchMock.mockImplementation(normal);
      await expect(p.refresh()).rejects.toThrow("call limit");
      await pass(14); // the poll of minute 20 falls in the pause
      expect(apiCalls()).toBe(1);
      await pass(6);
      await p.stop();
      expect(apiCalls()).toBe(3);
    });

    it("does not skip a step of the rain history because of the limit", async () => {
      settings.delete(SETTING("rain_backfill"));
      const base = fetchMock.getMockImplementation()!;
      fetchMock.mockImplementation(async (url: string) =>
        url.includes("/api/getmeasure")
          ? new Response(JSON.stringify({ error: { code: 26 } }), { status: 403 })
          : base(url),
      );
      const p = plugin();
      await p.start();
      await pass(120);
      await p.stop();
      expect(settings.get(SETTING("rain_backfill"))).toBeUndefined();
    });
  });

  it.each([
    [600_000, 3],
    [300_000, 6],
    [7_200_000, 2],
  ])("raises the alarm after about 30 minutes, two failures at least (%i ms)", (interval, failures) => {
    expect(alarmThreshold(interval)).toBe(failures);
  });

  const SETTING = (k: string) => `integration.netatmo_weather.${k}.${rainModule._id}`;
  const measureQueries = () =>
    fetchMock.mock.calls
      .map((c) => String(c[0]))
      .filter((u) => u.includes("/api/getmeasure"))
      .map((u) => new URL(u).searchParams);

  function routes(onMeasure: (q: URLSearchParams) => Response) {
    fetchMock.mockImplementation(async (url: string) => {
      if (url.includes("/oauth2/token")) return tokenResponse("t");
      if (url.includes("/api/getstationsdata")) {
        return new Response(JSON.stringify({ body: { devices: [station] }, status: "ok" }), {
          status: 200,
        });
      }
      return onMeasure(new URL(url).searchParams);
    });
  }

  it("still publishes the recent hours when the backfill step fails, and skips it after 3 failures", async () => {
    routes((q) =>
      q.get("date_end")
        ? new Response("range refused", { status: 400 })
        : measure({ [CURRENT_HOUR - H]: 0.4, [CURRENT_HOUR]: 0.1 }),
    );
    const p = plugin();
    await p.start();
    expect(rainUpdates().map((u) => u.ts)).toEqual([CURRENT_HOUR - H, CURRENT_HOUR]);
    expect(settings.get(SETTING("rain_backfill"))).toBeUndefined();
    await p.refresh!();
    expect(settings.get(SETTING("rain_backfill"))).toBeUndefined();
    await p.refresh!();
    await p.stop();
    // third failure: the step is skipped, the next poll moves on
    expect(Number(settings.get(SETTING("rain_backfill")))).toBe(CURRENT_HOUR - 23 * H - 1000 * H);
  });

  it("sends an hour once more after it closes, even with the same total", async () => {
    settings.set(SETTING("rain_backfill"), String(CURRENT_HOUR - 364 * 86_400));
    routes(() =>
      measure(
        Date.now() / 1000 < CURRENT_HOUR + H
          ? { [CURRENT_HOUR]: 0.1 }
          : { [CURRENT_HOUR]: 0.1, [CURRENT_HOUR + H]: 0 },
      ),
    );
    const p = plugin();
    await p.start();
    vi.setSystemTime((CURRENT_HOUR + H + 300) * 1000);
    updates.length = 0;
    await p.refresh!();
    await p.stop();
    expect(rainUpdates().map((u) => [u.ts, u.payload.rain])).toEqual([
      [CURRENT_HOUR, 0.1],
      [CURRENT_HOUR + H, 0],
    ]);
  });

  it("catches up the hours missed during an outage", async () => {
    settings.set(SETTING("rain_backfill"), String(CURRENT_HOUR - 364 * 86_400));
    settings.set(SETTING("rain_synced_to"), String(CURRENT_HOUR - 40 * H));
    routes(() => measure({ [CURRENT_HOUR - 39 * H]: 2, [CURRENT_HOUR]: 0.1 }));
    const p = plugin();
    await p.start();
    await p.stop();
    expect(measureQueries()[0].get("date_begin")).toBe(String(CURRENT_HOUR - 40 * H));
    expect(rainUpdates().map((u) => u.ts)).toEqual([CURRENT_HOUR - 39 * H, CURRENT_HOUR]);
    expect(settings.get(SETTING("rain_synced_to"))).toBe(String(CURRENT_HOUR));
  });

  it("lets sum_rain_24 age out when the hourly read fails, instead of freezing it", async () => {
    settings.set(SETTING("rain_backfill"), String(CURRENT_HOUR - 364 * 86_400));
    station.dashboard_data = { Temperature: 20 };
    const dash = rainModule.dashboard_data;
    rainModule.dashboard_data = { Rain: 0, sum_rain_1: 0, sum_rain_24: 0, time_utc: NOW_S - 300 };
    routes(() => measure({ [CURRENT_HOUR - H]: 12 }));
    const p = plugin();
    await p.start();
    // 25 hours later, every hourly read fails
    vi.setSystemTime((NOW_S + 25 * H) * 1000);
    rainModule.dashboard_data = { Rain: 0, sum_rain_1: 0, sum_rain_24: 0, time_utc: NOW_S + 25 * H - 300 };
    routes(() => new Response("too many", { status: 429 }));
    updates.length = 0;
    await p.refresh!();
    await p.stop();
    rainModule.dashboard_data = dash;
    expect(updates.filter((u) => "sum_rain_24" in u.payload).map((u) => u.payload.sum_rain_24)).toEqual([0]);
  });
});
