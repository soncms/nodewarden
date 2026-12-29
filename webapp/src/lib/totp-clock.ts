import { calcTotpNow, type TotpCodeResult } from './crypto';

// Keep one code only for the lifetime of its mounted view. The secret, period
// and hash algorithm belong to that view; no global cache survives vault lock.
export function createTotpClock(secret: string, calculate = calcTotpNow) {
  let cached: { counter: number; code: string; period: number } | null = null;
  return async (nowMs = Date.now()): Promise<TotpCodeResult | null> => {
    const second = Math.floor(nowMs / 1000);
    if (cached && cached.counter === Math.floor(second / cached.period)) {
      return { code: cached.code, period: cached.period, remain: cached.period - (second % cached.period) };
    }
    const result = await calculate(secret, nowMs);
    if (result) {
      cached = { counter: Math.floor(second / result.period), code: result.code, period: result.period };
    }
    return result;
  };
}
