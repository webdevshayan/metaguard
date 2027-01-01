/**
 * Detection heuristics — DEFENSIVE implementation detail.
 * The public README documents the API, not these rules; this module is the
 * only place they live. Heuristics are additive signals combined into a
 * confidence score; nothing here is a security boundary by itself — the
 * verdict is advisory for the site owner.
 */

export interface VerifySignals {
  userAgent?: string;
  headerNames?: string[]; // ordered header names as received
  tlsFingerprintHash?: string; // JA3-style hash when the edge provides it
  /** Behavioral signals from the optional client snippet. */
  behavioral?: {
    pointerMoves?: number;
    keyEvents?: number;
    dwellMs?: number;
  };
  /** ms since the previous request from the same visitor (site-supplied). */
  intervalMs?: number;
}

export interface Verdict {
  verdict: "human" | "bot" | "unknown";
  confidence: number; // 0..1
  reasons: string[]; // kept in signals_json, not exposed in public docs
}

const KNOWN_BOT_UA =
  /(bot|crawler|spider|slurp|bingpreview|duckduckbot|baiduspider|yandex|facebookexternalhit|linkedinbot|twitterbot|whatsapp|telegrambot|headlesschrome|puppeteer|playwright|phantomjs|selenium|curl\/|wget|python-requests|go-http-client|java\/|okhttp|scrapy|httpclient|libwww)/i;

const BROWSER_HEADERS = [
  "accept-language",
  "sec-fetch-site",
  "sec-fetch-mode",
  "sec-ch-ua",
  "sec-ch-ua-platform",
  "upgrade-insecure-requests",
];

export function detect(signal: VerifySignals): Verdict {
  const reasons: string[] = [];
  let botScore = 0; // additive; each independent signal contributes a bit
  let humanScore = 0;
  let evidence = 0;

  const ua = signal.userAgent ?? "";
  if (ua) {
    evidence++;
    if (KNOWN_BOT_UA.test(ua)) {
      botScore += 3;
      reasons.push("ua:known-bot-pattern");
    } else if (/^Mozilla\/5\.0 \((Windows|Macintosh|X11|Linux)/.test(ua)) {
      humanScore += 1;
      reasons.push("ua:browser-shape");
    } else {
      botScore += 1;
      reasons.push("ua:non-browser-shape");
    }
  }

  const headers = new Set((signal.headerNames ?? []).map((h) => h.toLowerCase()));
  if (signal.headerNames && signal.headerNames.length > 0) {
    evidence++;
    const present = BROWSER_HEADERS.filter((h) => headers.has(h)).length;
    if (present >= 3) {
      humanScore += 2;
      reasons.push("headers:browser-consistent");
    } else if (present === 0) {
      botScore += 2;
      reasons.push("headers:no-browser-hints");
    }
  }

  if (signal.tlsFingerprintHash) {
    evidence++;
    // Hash presence is neutral; the dashboard compares against site history.
    humanScore += 0.5;
    reasons.push("tls:present");
  }

  const b = signal.behavioral;
  if (b && (b.pointerMoves !== undefined || b.keyEvents !== undefined)) {
    evidence++;
    const interactions = (b.pointerMoves ?? 0) + (b.keyEvents ?? 0);
    if (interactions >= 3 && (b.dwellMs ?? 0) >= 500) {
      humanScore += 3;
      reasons.push("behavior:interactive");
    } else if (interactions === 0 && (b.dwellMs ?? 0) < 150) {
      botScore += 2;
      reasons.push("behavior:inert-fast");
    }
  }

  if (typeof signal.intervalMs === "number") {
    evidence++;
    if (signal.intervalMs >= 0 && signal.intervalMs < 120) {
      botScore += 1;
      reasons.push("timing:sub-120ms");
    } else if (signal.intervalMs > 2_000) {
      humanScore += 0.5;
      reasons.push("timing:human-paced");
    }
  }

  if (evidence === 0) return { verdict: "unknown", confidence: 0.2, reasons: ["no-signals"] };

  const total = botScore + humanScore;
  // Confidence scales with the amount of evidence.
  const confidence = Math.min(0.99, 0.4 + 0.15 * Math.min(evidence, 4)) * (total > 0 ? (Math.max(botScore, humanScore) / total) : 0);

  if (botScore >= 3 && botScore > humanScore * 2) {
    return { verdict: "bot", confidence: round(confidence), reasons };
  }
  if (humanScore >= 2 && humanScore > botScore * 2) {
    return { verdict: "human", confidence: round(confidence), reasons };
  }
  if (botScore > humanScore) return { verdict: "bot", confidence: round(Math.max(0.5, confidence * 0.7)), reasons };
  if (humanScore > botScore) return { verdict: "human", confidence: round(Math.max(0.5, confidence * 0.7)), reasons };
  return { verdict: "unknown", confidence: round(confidence * 0.5), reasons };
}

function round(n: number): number {
  return Math.max(0, Math.min(0.99, Math.round(n * 1000) / 1000));
}
