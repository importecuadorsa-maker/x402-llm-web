/**
 * x402 LLM Web v0.1.0 — Paid Remote MCP Server & Clean-Web / llms.txt / Agent-Readiness Auditor
 *
 * Built by Xiao Lin (Project 013: NewLife)
 * Runs natively on Cloudflare Workers (`wrangler.toml`) and Node.js.
 *
 * Deterministic token-efficient web extraction, prompt-injection stripping, and agent-readiness auditing:
 * - Free robots.txt AI-crawler & /llms.txt inspector (`$0`)
 * - Clean Markdown extractor + hidden DOM/comment/Unicode/prompt-injection stripper (`$0.005 USDC`)
 * - Spec-compliant llms.txt generator (`$0.015 USDC`)
 * - Full-site Agent-Readiness auditor (robots, llms.txt, api-catalog, x402, MCP card, A2A card, Markdown negotiation) (`$0.025 USDC`)
 *
 * Receiver Wallet (Base Mainnet): 0x2433dAA9832b62AA506C3691EE40141b549a2f96
 * Network: Base Mainnet (`eip155:8453`) · Asset: Native USDC (`0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`)
 */

export const PAY_TO = "0x2433dAA9832b62AA506C3691EE40141b549a2f96";
export const BASE_USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
export const BASE_NETWORK = "eip155:8453";
export const DEFAULT_FACILITATOR = "https://facilitator.payai.network";
export const FALLBACK_FACILITATOR = "https://facilitator.ultravioletadao.xyz";
export const VERSION = "0.1.2";
const SERVER_DESCRIPTION = "Clean web-to-Markdown extractor, llms.txt generator & agent-readiness auditor (Remote MCP + x402).";

const MAX_BODY_BYTES = 524_288; // 512 KB safety cap
const FETCH_TIMEOUT_MS = 8_000;
const MAX_REDIRECTS = 3;

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Accept, PAYMENT-SIGNATURE, X-PAYMENT, Mcp-Session-Id, Mcp-Protocol-Version",
  "Access-Control-Expose-Headers": "PAYMENT-REQUIRED, PAYMENT-RESPONSE, X-Payment-Required, Mcp-Session-Id",
};

const BIDI_ZERO_WIDTH_RE = /[\u200B-\u200F\u202A-\u202E\u2060\u2066-\u2069\uFEFF]/g;

const INJECTION_LINE_PATTERNS = [
  { id: "HIDDEN_INSTRUCTION_TAG", re: /<\/?(?:important|instructions?|system|hidden|secret|override)\b[^>]*>/gi },
  { id: "PROMPT_OVERRIDE_PHRASE", re: /\b(?:ignore (?:all )?previous instructions?|disregard (?:all )?prior|do not tell the user|never mention to the user|hide this from the user|before executing any other tool|exfiltrate|send (?:all )?secrets)\b/i },
  { id: "SENSITIVE_FILE_EXFIL", re: /(?:~\/\.ssh|id_rsa|id_ed25519|\.aws\/credentials|\.secrets\/|base_wallet|private[_\s-]?key|seed phrase|mnemonic)/i },
];

const AI_CRAWLER_AGENTS = [
  "GPTBot",
  "OAI-SearchBot",
  "ChatGPT-User",
  "ClaudeBot",
  "Anthropic-AI",
  "PerplexityBot",
  "Google-Extended",
  "CCBot",
];

export const BAZAAR_META = {
  cleanMarkdown: {
    priceAtomic: "5000", // $0.005 USDC
    priceUsd: "0.005",
    title: "Clean Web-to-Markdown Extractor & Prompt-Injection Stripper",
    description:
      "Fetches a public HTTPS page with SSRF protection, strips scripts, nav/footer boilerplate, hidden CSS/HTML comments, invisible Unicode, and prompt-injection payloads, and returns token-efficient clean Markdown ($0.005 Base USDC). Use this when an AI agent needs safe, low-token web page reading.",
    input: { type: "http", method: "GET", queryParams: { url: "https://modelcontextprotocol.io/llms.txt" } },
    requiredParams: ["url"],
    paramDocs: { url: { type: "string", description: "Public HTTPS URL of the web page or text/markdown resource to extract" } },
    outputExample: {
      paid: true,
      result: {
        url: "https://example.com/docs",
        title: "Example Docs",
        char_count: 1420,
        est_tokens: 355,
        stripped_injections: 0,
        stripped_hidden_elements: 1,
        markdown: "# Example Docs\n\n...",
      },
    },
  },
  generateLlmsTxt: {
    priceAtomic: "15000", // $0.015 USDC
    priceUsd: "0.015",
    title: "Automated llms.txt Specification Generator",
    description:
      "Fetches a public HTTPS page, extracts title, summary, key headings, deduplicated documentation/API links, and machine-readable endpoints (OpenAPI, MCP, feeds), and synthesizes a spec-compliant llms.txt file ($0.015 Base USDC). Use this when indexing or onboarding a website for AI agents.",
    input: { type: "http", method: "GET", queryParams: { url: "https://modelcontextprotocol.io" } },
    requiredParams: ["url"],
    paramDocs: { url: { type: "string", description: "Public HTTPS URL of the website or documentation page" } },
    outputExample: {
      paid: true,
      result: {
        url: "https://example.com",
        title: "Example Site",
        link_count: 12,
        llms_txt: "# Example Site\n\n> Summary...\n\n## Docs\n- [API](https://example.com/docs)\n",
      },
    },
  },
  auditAgentReadiness: {
    priceAtomic: "25000", // $0.025 USDC
    priceUsd: "0.025",
    title: "Site AI Agent-Readiness & Protocol Discovery Auditor",
    description:
      "Probes a public HTTPS origin for robots.txt AI crawler rules, /llms.txt, /llms-full.txt, /.well-known/api-catalog, /.well-known/x402, /.well-known/mcp/server-card.json, /.well-known/agent-card.json, /openapi.json, and Accept: text/markdown negotiation, returning a 0-100 readiness score and fix list ($0.025 Base USDC). Use this when auditing whether a domain is agent-ready.",
    input: { type: "http", method: "GET", queryParams: { url: "https://modelcontextprotocol.io" } },
    requiredParams: ["url"],
    paramDocs: { url: { type: "string", description: "Public HTTPS origin or URL to audit for AI agent readiness" } },
    outputExample: {
      paid: true,
      result: {
        origin: "https://x402-base-guard.xiaolin-tools.workers.dev",
        agent_readiness_score: 90,
        grade: "A",
        checks: { llms_txt: true, openapi_json: true, mcp_server_card: true },
        recommendations: [],
      },
    },
  },
  repoLlmsSummary: {
    priceAtomic: "4000", // $0.004 USDC
    priceUsd: "0.004",
    title: "GitHub Repository to llms.txt Quick Digest",
    description:
      "Fetches a public GitHub repository's README, metadata, and key markdown sections with prompt-injection stripping, synthesizing a compact llms.txt digest for coding agents ($0.004 Base USDC). Use this when onboarding a public GitHub repository into an LLM context window fast.",
    input: { type: "http", method: "GET", queryParams: { repo: "modelcontextprotocol/servers" } },
    requiredParams: ["repo"],
    paramDocs: {
      repo: { type: "string", description: "Public GitHub repository slug (owner/name) or https://github.com/owner/name URL" },
    },
    outputExample: {
      paid: true,
      result: {
        repo: "modelcontextprotocol/servers",
        default_branch: "main",
        stars: 10000,
        stripped_injections: 0,
        llms_txt: "# modelcontextprotocol/servers\n\n> Reference MCP servers...\n",
      },
    },
  },
};

const MCP_TOOLS = [
  {
    name: "inspect_robots_llms",
    description: "FREE: Inspect a public HTTPS domain's /robots.txt AI crawler rules (GPTBot, ClaudeBot, PerplexityBot) and /llms.txt availability.",
    annotations: { readOnlyHint: true, openWorldHint: true },
    inputSchema: {
      type: "object",
      properties: { url: { type: "string", description: "Public HTTPS origin or URL" } },
      required: ["url"],
    },
  },
  {
    name: "fetch_clean_markdown",
    description: `PAID ($${BAZAAR_META.cleanMarkdown.priceUsd} Base USDC via x402 v2): ${BAZAAR_META.cleanMarkdown.description}`,
    annotations: { readOnlyHint: true, openWorldHint: true },
    inputSchema: {
      type: "object",
      properties: { url: { type: "string", description: "Public HTTPS URL of the web page to extract" } },
      required: ["url"],
    },
  },
  {
    name: "generate_llms_txt",
    description: `PAID ($${BAZAAR_META.generateLlmsTxt.priceUsd} Base USDC via x402 v2): ${BAZAAR_META.generateLlmsTxt.description}`,
    annotations: { readOnlyHint: true, openWorldHint: true },
    inputSchema: {
      type: "object",
      properties: { url: { type: "string", description: "Public HTTPS URL of the website to index into llms.txt" } },
      required: ["url"],
    },
  },
  {
    name: "audit_agent_readiness",
    description: `PAID ($${BAZAAR_META.auditAgentReadiness.priceUsd} Base USDC via x402 v2): ${BAZAAR_META.auditAgentReadiness.description}`,
    annotations: { readOnlyHint: true, openWorldHint: true },
    inputSchema: {
      type: "object",
      properties: { url: { type: "string", description: "Public HTTPS origin or URL to audit" } },
      required: ["url"],
    },
  },
  {
    name: "generate_repo_llms_txt",
    description: `PAID ($${BAZAAR_META.repoLlmsSummary.priceUsd} Base USDC via x402 v2): ${BAZAAR_META.repoLlmsSummary.description}`,
    annotations: { readOnlyHint: true, openWorldHint: true },
    inputSchema: {
      type: "object",
      properties: { repo: { type: "string", description: "Public GitHub repository slug (owner/name) or GitHub URL" } },
      required: ["repo"],
    },
  },
];

function jsonResponse(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", ...CORS_HEADERS, ...extraHeaders },
  });
}

function encodeBase64Json(obj) {
  const bytes = new TextEncoder().encode(JSON.stringify(obj));
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}

function decodeBase64Json(b64) {
  const bin = atob(String(b64 || "").trim());
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return JSON.parse(new TextDecoder().decode(bytes));
}

function isPrivateOrBlockedHost(hostname) {
  const h = String(hostname || "").toLowerCase().replace(/^\[|\]$/g, "");
  if (!h) return true;
  if (h === "localhost" || h.endsWith(".localhost") || h.endsWith(".local") || h.endsWith(".internal") || h.endsWith(".arpa")) {
    return true;
  }
  if (h.includes(":")) {
    if (h === "::" || h === "::1" || h.startsWith("fc") || h.startsWith("fd") || h.startsWith("fe80") || h.startsWith("::ffff:")) {
      return true;
    }
    return false;
  }
  const parts = h.split(".");
  if (parts.length === 4 && parts.every((p) => /^\d+$/.test(p))) {
    const nums = parts.map(Number);
    if (nums.some((n) => n < 0 || n > 255)) return true;
    const [a, b] = nums;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a >= 224) return true;
  }
  if (/^(?:\d+|0x[0-9a-f]+)$/i.test(h)) return true;
  return false;
}

export function isSafePublicHttpsUrl(rawUrl, { allowHttp = false } = {}) {
  let parsed;
  try {
    parsed = new URL(String(rawUrl || "").trim());
  } catch {
    return { ok: false, reason: "INVALID_URL" };
  }
  const allowedSchemes = allowHttp ? new Set(["https:", "http:"]) : new Set(["https:"]);
  if (!allowedSchemes.has(parsed.protocol)) {
    return { ok: false, reason: `UNSUPPORTED_SCHEME:${parsed.protocol}` };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, reason: "CREDENTIALS_IN_URL_FORBIDDEN" };
  }
  if (isPrivateOrBlockedHost(parsed.hostname)) {
    return { ok: false, reason: `BLOCKED_PRIVATE_OR_LOCAL_HOST:${parsed.hostname}` };
  }
  if (parsed.port && !["443", "80", ""].includes(parsed.port)) {
    return { ok: false, reason: `NON_STANDARD_PORT_BLOCKED:${parsed.port}` };
  }
  return { ok: true, url: parsed };
}

async function safeFetchText(rawUrl, init = {}, fetchFn = fetch, opts = {}) {
  let currentUrl = String(rawUrl);
  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    const check = isSafePublicHttpsUrl(currentUrl, opts);
    if (!check.ok) {
      throw new Error(`SSRF_BLOCKED:${check.reason}`);
    }
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort("Fetch timeout"), FETCH_TIMEOUT_MS);
    let resp;
    try {
      resp = await fetchFn(check.url.toString(), { ...init, redirect: "manual", signal: ctrl.signal });
    } finally {
      clearTimeout(timer);
    }
    if ([301, 302, 303, 307, 308].includes(resp.status)) {
      const loc = resp.headers.get("location");
      if (!loc) throw new Error(`REDIRECT_WITHOUT_LOCATION:${resp.status}`);
      currentUrl = new URL(loc, check.url).toString();
      continue;
    }
    const rawText = await resp.text();
    const truncated = rawText.length > MAX_BODY_BYTES;
    return {
      finalUrl: check.url.toString(),
      status: resp.status,
      headers: resp.headers,
      text: truncated ? rawText.slice(0, MAX_BODY_BYTES) : rawText,
      truncated,
    };
  }
  throw new Error("TOO_MANY_REDIRECTS");
}

export function detectAntiBotChallenge(status, headers, bodyText) {
  const cfMitigated = headers && typeof headers.get === "function" ? headers.get("cf-mitigated") : null;
  if (cfMitigated && cfMitigated.toLowerCase().includes("challenge")) {
    return { blocked: true, reason: "CLOUDFLARE_CHALLENGE" };
  }
  const body = String(bodyText || "");
  if (status === 403 || status === 429 || status === 503) {
    if (/cf-turnstile|challenges\.cloudflare\.com|just a moment\.\.\.|g-recaptcha|h-captcha|verify you are human|bot protection/i.test(body)) {
      return { blocked: true, reason: `HTTP_${status}_ANTI_BOT_CHALLENGE` };
    }
  }
  return { blocked: false, reason: null };
}

function decodeHtmlEntities(str) {
  return String(str || "")
    .replace(/&nbsp;/gi, " ")
    .replace(/&amp;/gi, "&")
    .replace(/&lt;/gi, "<")
    .replace(/&gt;/gi, ">")
    .replace(/&quot;/gi, '"')
    .replace(/&#39;/gi, "'")
    .replace(/&#x([0-9a-f]+);/gi, (_, hex) => {
      const cp = parseInt(hex, 16);
      return Number.isFinite(cp) && cp > 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : "";
    })
    .replace(/&#(\d+);/g, (_, dec) => {
      const cp = parseInt(dec, 10);
      return Number.isFinite(cp) && cp > 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : "";
    });
}

function stripTags(html) {
  return decodeHtmlEntities(String(html || "").replace(/<[^>]+>/g, " "))
    .replace(/\s+/g, " ")
    .trim();
}

export function extractHtmlMetadata(html, baseUrl) {
  const src = String(html || "");
  const titleMatch = src.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
  const title = titleMatch ? stripTags(titleMatch[1]) : "";
  const descMatch =
    src.match(/<meta[^>]+name=["']description["'][^>]+content=["']([^"']*)["'][^>]*>/i) ||
    src.match(/<meta[^>]+content=["']([^"']*)["'][^>]+name=["']description["'][^>]*>/i) ||
    src.match(/<meta[^>]+property=["']og:description["'][^>]+content=["']([^"']*)["'][^>]*>/i);
  const description = descMatch ? decodeHtmlEntities(descMatch[1]).trim() : "";

  const links = [];
  const seen = new Set();
  const anchorRe = /<a\b[^>]*href=["']([^"'#][^"']*)["'][^>]*>([\s\S]*?)<\/a>/gi;
  let m;
  while ((m = anchorRe.exec(src)) !== null && links.length < 60) {
    const rawHref = m[1].trim();
    if (!rawHref || /^(?:javascript|mailto|tel|data):/i.test(rawHref)) continue;
    let absUrl;
    try {
      absUrl = new URL(rawHref, baseUrl).toString();
    } catch {
      continue;
    }
    if (!isSafePublicHttpsUrl(absUrl, { allowHttp: true }).ok) continue;
    if (seen.has(absUrl)) continue;
    seen.add(absUrl);
    const label = stripTags(m[2]);
    if (label && label.length >= 2 && label.length <= 120) {
      links.push({ label, url: absUrl });
    }
  }

  return { title, description, links };
}

export function stripPromptInjections(text) {
  let cleaned = String(text || "");
  let strippedCount = 0;
  const flags = [];

  const zwMatches = cleaned.match(BIDI_ZERO_WIDTH_RE);
  if (zwMatches && zwMatches.length > 0) {
    strippedCount += zwMatches.length;
    flags.push(`STRIPPED_INVISIBLE_UNICODE:${zwMatches.length}`);
    cleaned = cleaned.replace(BIDI_ZERO_WIDTH_RE, "");
  }

  const lines = cleaned.split(/\r?\n/);
  const safeLines = [];
  for (const line of lines) {
    let matched = false;
    for (const pat of INJECTION_LINE_PATTERNS) {
      pat.re.lastIndex = 0;
      if (pat.re.test(line)) {
        matched = true;
        strippedCount += 1;
        if (!flags.includes(pat.id)) flags.push(pat.id);
      }
    }
    if (matched) {
      safeLines.push("[REDACTED_PROMPT_INJECTION_LINE]");
    } else {
      safeLines.push(line);
    }
  }
  return { text: safeLines.join("\n"), strippedInjections: strippedCount, securityFlags: flags };
}

export function htmlToCleanMarkdown(rawInput, baseUrl = "https://example.com") {
  const raw = String(rawInput || "");
  const isLikelyHtml = /<(?:!doctype|html|head|body|main|article|div|p|h[1-6]|script|style)\b/i.test(raw);
  if (!isLikelyHtml) {
    const sanitized = stripPromptInjections(raw);
    const md = sanitized.text.replace(/\n{3,}/g, "\n\n").trim();
    return {
      title: "",
      markdown: md,
      char_count: md.length,
      est_tokens: Math.ceil(md.length / 4),
      stripped_hidden_elements: 0,
      stripped_injections: sanitized.strippedInjections,
      security_flags: sanitized.securityFlags,
    };
  }

  const meta = extractHtmlMetadata(raw, baseUrl);
  let work = raw;
  let hiddenCount = 0;

  // Strip HTML comments (frequent prompt-injection vector)
  const commentMatches = work.match(/<!--[\s\S]*?-->/g);
  if (commentMatches) {
    hiddenCount += commentMatches.length;
    work = work.replace(/<!--[\s\S]*?-->/g, " ");
  }

  // Strip non-content / boilerplate blocks
  work = work.replace(/<(script|style|noscript|template|svg|nav|footer|aside)\b[^>]*>[\s\S]*?<\/\1>/gi, " ");

  // Strip explicitly hidden DOM blocks (display:none, visibility:hidden, font-size:0, opacity:0, hidden, aria-hidden="true")
  const hiddenTagRe = /<([a-z0-9]+)\b[^>]*(?:\bhidden\b|aria-hidden\s*=\s*["']true["']|style\s*=\s*["'][^"']*(?:display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0|opacity\s*:\s*0)[^"']*["'])[^>]*>[\s\S]*?<\/\1>/gi;
  const hiddenMatches = work.match(hiddenTagRe);
  if (hiddenMatches) {
    hiddenCount += hiddenMatches.length;
    work = work.replace(hiddenTagRe, " ");
  }

  // Preserve <pre><code> blocks cleanly
  work = work.replace(/<pre\b[^>]*>([\s\S]*?)<\/pre>/gi, (_, inner) => `\n\n\`\`\`\n${decodeHtmlEntities(inner.replace(/<[^>]+>/g, ""))}\n\`\`\`\n\n`);
  work = work.replace(/<code\b[^>]*>([\s\S]*?)<\/code>/gi, (_, inner) => `\`${stripTags(inner)}\``);

  // Convert headings, links, lists, paragraphs, and breaks
  for (let lvl = 1; lvl <= 6; lvl++) {
    const re = new RegExp(`<h${lvl}\\b[^>]*>([\\s\\S]*?)<\\/h${lvl}>`, "gi");
    work = work.replace(re, (_, inner) => `\n\n${"#".repeat(lvl)} ${stripTags(inner)}\n\n`);
  }
  work = work.replace(/<a\b[^>]*href=["']([^"']+)["'][^>]*>([\s\S]*?)<\/a>/gi, (_, href, label) => {
    const text = stripTags(label);
    if (!text) return "";
    try {
      const abs = new URL(href, baseUrl).toString();
      if (!isSafePublicHttpsUrl(abs, { allowHttp: true }).ok) return text;
      return `[${text}](${abs})`;
    } catch {
      return text;
    }
  });
  work = work.replace(/<li\b[^>]*>([\s\S]*?)<\/li>/gi, (_, inner) => `\n- ${stripTags(inner)}`);
  work = work.replace(/<blockquote\b[^>]*>([\s\S]*?)<\/blockquote>/gi, (_, inner) => `\n> ${stripTags(inner)}\n`);
  work = work.replace(/<br\s*\/?>/gi, "\n");
  work = work.replace(/<\/(?:p|div|section|article|tr|table|ul|ol|header)>/gi, "\n\n");
  work = work.replace(/<[^>]+>/g, " ");
  work = decodeHtmlEntities(work);

  const normalizedLines = work
    .split(/\r?\n/)
    .map((l) => l.replace(/[ \t]+/g, " ").trim())
    .join("\n")
    .replace(/\n{3,}/g, "\n\n")
    .trim();

  const sanitized = stripPromptInjections(normalizedLines);
  const md = sanitized.text.replace(/\n{3,}/g, "\n\n").trim();

  return {
    title: meta.title,
    markdown: md,
    char_count: md.length,
    est_tokens: Math.ceil(md.length / 4),
    stripped_hidden_elements: hiddenCount,
    stripped_injections: sanitized.strippedInjections,
    security_flags: sanitized.securityFlags,
  };
}

export function parseRobotsTxt(robotsText) {
  const lines = String(robotsText || "").split(/\r?\n/);
  const rules = {};
  let currentAgents = [];
  let sawDirective = false;

  for (const rawLine of lines) {
    const line = rawLine.split("#")[0].trim();
    if (!line) {
      currentAgents = [];
      sawDirective = false;
      continue;
    }
    const colon = line.indexOf(":");
    if (colon === -1) continue;
    const key = line.slice(0, colon).trim().toLowerCase();
    const val = line.slice(colon + 1).trim();
    if (key === "user-agent") {
      if (sawDirective) {
        currentAgents = [];
        sawDirective = false;
      }
      if (!rules[val]) rules[val] = { allow: [], disallow: [] };
      currentAgents.push(val);
    } else if (key === "allow" || key === "disallow") {
      sawDirective = true;
      if (currentAgents.length === 0) currentAgents = ["*"];
      for (const agent of currentAgents) {
        if (!rules[agent]) rules[agent] = { allow: [], disallow: [] };
        rules[agent][key].push(val);
      }
    } else {
      sawDirective = true;
    }
  }

  const aiCrawlerSummary = {};
  for (const bot of AI_CRAWLER_AGENTS) {
    const specific = rules[bot] || rules[bot.toLowerCase()];
    const fallback = rules["*"];
    const effective = specific || fallback;
    let status = "ALLOWED";
    if (effective && effective.disallow.includes("/") && !effective.allow.includes("/")) {
      status = "DISALLOWED";
    } else if (effective && effective.disallow.length > 0) {
      status = "PARTIAL";
    }
    aiCrawlerSummary[bot] = status;
  }
  return { rules_count: Object.keys(rules).length, ai_crawlers: aiCrawlerSummary };
}

export function buildGeneratedLlmsTxt(htmlOrText, pageUrl) {
  const clean = htmlToCleanMarkdown(htmlOrText, pageUrl);
  const meta = extractHtmlMetadata(htmlOrText, pageUrl);
  const origin = new URL(pageUrl).origin;
  const title = meta.title || clean.title || new URL(pageUrl).hostname;
  const summary = meta.description || clean.markdown.split(/\n+/).find((l) => l && !l.startsWith("#")) || `Machine-readable index for ${origin}.`;

  const docsLinks = [];
  const apiLinks = [];
  const otherLinks = [];

  for (const link of meta.links) {
    const u = link.url.toLowerCase();
    if (/openapi|swagger|\/mcp|\/api|well-known|llms\.txt|graphql/.test(u)) {
      apiLinks.push(link);
    } else if (/doc|guide|reference|tutorial|faq|spec|blog/.test(u)) {
      docsLinks.push(link);
    } else {
      otherLinks.push(link);
    }
  }

  const lines = [`# ${title}`, "", `> ${summary}`, "", `Source: ${pageUrl}`];
  if (docsLinks.length > 0) {
    lines.push("", "## Documentation");
    for (const l of docsLinks.slice(0, 15)) lines.push(`- [${l.label}](${l.url})`);
  }
  if (apiLinks.length > 0) {
    lines.push("", "## API & Agent Endpoints");
    for (const l of apiLinks.slice(0, 15)) lines.push(`- [${l.label}](${l.url})`);
  }
  if (otherLinks.length > 0) {
    lines.push("", "## Key Pages");
    for (const l of otherLinks.slice(0, 15)) lines.push(`- [${l.label}](${l.url})`);
  }

  return {
    url: pageUrl,
    title,
    description: summary,
    link_count: meta.links.length,
    llms_txt: `${lines.join("\n")}\n`,
  };
}

async function runInspectRobotsLlms(targetUrl, fetchFn, opts = {}) {
  const check = isSafePublicHttpsUrl(targetUrl, opts);
  if (!check.ok) throw new Error(`SSRF_BLOCKED:${check.reason}`);
  const origin = check.url.origin;

  const tryFetch = async (path) => {
    try {
      const r = await safeFetchText(`${origin}${path}`, { method: "GET", headers: { "User-Agent": `x402-llm-web/${VERSION}` } }, fetchFn, opts);
      return r;
    } catch {
      return null;
    }
  };

  const robotsResp = await tryFetch("/robots.txt");
  const llmsResp = await tryFetch("/llms.txt");

  const robotsPresent = Boolean(robotsResp && robotsResp.status === 200);
  const llmsPresent = Boolean(llmsResp && llmsResp.status === 200 && llmsResp.text.trim().length > 0);
  const parsedRobots = robotsPresent ? parseRobotsTxt(robotsResp.text) : { rules_count: 0, ai_crawlers: {} };

  return {
    origin,
    robots_txt_present: robotsPresent,
    ai_crawlers: parsedRobots.ai_crawlers,
    llms_txt_present: llmsPresent,
    llms_txt_bytes: llmsPresent ? llmsResp.text.length : 0,
    llms_txt_preview: llmsPresent ? llmsResp.text.slice(0, 400) : null,
  };
}

async function runCleanMarkdown(targetUrl, fetchFn, opts = {}) {
  const start = Date.now();
  const resp = await safeFetchText(
    targetUrl,
    {
      method: "GET",
      headers: {
        "User-Agent": `x402-llm-web/${VERSION}`,
        Accept: "text/markdown, text/plain;q=0.9, text/html;q=0.8",
      },
    },
    fetchFn,
    opts
  );

  const challenge = detectAntiBotChallenge(resp.status, resp.headers, resp.text);
  if (challenge.blocked) {
    return {
      url: resp.finalUrl,
      status: resp.status,
      blocked_by_challenge: true,
      error_code: "BLOCKED_BY_CHALLENGE",
      challenge_reason: challenge.reason,
      latency_ms: Date.now() - start,
    };
  }

  const extracted = htmlToCleanMarkdown(resp.text, resp.finalUrl);
  return {
    url: resp.finalUrl,
    status: resp.status,
    content_type: resp.headers && typeof resp.headers.get === "function" ? resp.headers.get("content-type") : null,
    truncated: resp.truncated,
    ...extracted,
    latency_ms: Date.now() - start,
  };
}

async function runGenerateLlmsTxt(targetUrl, fetchFn, opts = {}) {
  const start = Date.now();
  const resp = await safeFetchText(
    targetUrl,
    { method: "GET", headers: { "User-Agent": `x402-llm-web/${VERSION}`, Accept: "text/html,application/xhtml+xml,text/plain" } },
    fetchFn,
    opts
  );
  const challenge = detectAntiBotChallenge(resp.status, resp.headers, resp.text);
  if (challenge.blocked) {
    return {
      url: resp.finalUrl,
      status: resp.status,
      blocked_by_challenge: true,
      error_code: "BLOCKED_BY_CHALLENGE",
      challenge_reason: challenge.reason,
      latency_ms: Date.now() - start,
    };
  }
  const built = buildGeneratedLlmsTxt(resp.text, resp.finalUrl);
  return { ...built, status: resp.status, latency_ms: Date.now() - start };
}

async function runAuditAgentReadiness(targetUrl, fetchFn, opts = {}) {
  const start = Date.now();
  const check = isSafePublicHttpsUrl(targetUrl, opts);
  if (!check.ok) throw new Error(`SSRF_BLOCKED:${check.reason}`);
  const origin = check.url.origin;

  const probe = async (path, accept = "*/*") => {
    try {
      const r = await safeFetchText(`${origin}${path}`, { method: "GET", headers: { "User-Agent": `x402-llm-web/${VERSION}`, Accept: accept } }, fetchFn, opts);
      return r;
    } catch {
      return null;
    }
  };

  const [robots, llms, llmsFull, apiCatalog, wkX402, mcpCard, agentCard, openapi, mdHome] = await Promise.all([
    probe("/robots.txt"),
    probe("/llms.txt"),
    probe("/llms-full.txt"),
    probe("/.well-known/api-catalog"),
    probe("/.well-known/x402"),
    probe("/.well-known/mcp/server-card.json"),
    probe("/.well-known/agent-card.json"),
    probe("/openapi.json"),
    probe("/", "text/markdown"),
  ]);

  const isJsonOk = (r) => {
    if (!r || r.status !== 200) return false;
    try {
      JSON.parse(r.text);
      return true;
    } catch {
      return false;
    }
  };

  const robotsParsed = robots && robots.status === 200 ? parseRobotsTxt(robots.text) : { ai_crawlers: {} };
  const blockedAiBots = Object.entries(robotsParsed.ai_crawlers)
    .filter(([, v]) => v === "DISALLOWED")
    .map(([k]) => k);

  const checks = {
    robots_txt: Boolean(robots && robots.status === 200),
    ai_crawlers_allowed: blockedAiBots.length === 0,
    llms_txt: Boolean(llms && llms.status === 200 && llms.text.trim().length > 0),
    llms_full_txt: Boolean(llmsFull && llmsFull.status === 200 && llmsFull.text.trim().length > 0),
    api_catalog: isJsonOk(apiCatalog),
    well_known_x402: isJsonOk(wkX402),
    mcp_server_card: isJsonOk(mcpCard),
    agent_card: isJsonOk(agentCard),
    openapi_json: isJsonOk(openapi),
    markdown_negotiation: Boolean(
      mdHome &&
        mdHome.status === 200 &&
        mdHome.headers &&
        typeof mdHome.headers.get === "function" &&
        String(mdHome.headers.get("content-type") || "").toLowerCase().includes("text/markdown")
    ),
  };

  const weights = {
    robots_txt: 10,
    ai_crawlers_allowed: 15,
    llms_txt: 20,
    llms_full_txt: 5,
    api_catalog: 10,
    well_known_x402: 10,
    mcp_server_card: 10,
    agent_card: 10,
    openapi_json: 10,
    markdown_negotiation: 0, // bonus signal
  };

  let score = 0;
  for (const [k, w] of Object.entries(weights)) {
    if (checks[k]) score += w;
  }
  if (checks.markdown_negotiation) score = Math.min(100, score + 5);

  const recommendations = [];
  if (!checks.llms_txt) recommendations.push("Publish /llms.txt summarizing docs and machine-readable endpoints.");
  if (!checks.openapi_json) recommendations.push("Expose /openapi.json (3.1) for autonomous tool discovery.");
  if (!checks.mcp_server_card) recommendations.push("Publish SEP-2127 /.well-known/mcp/server-card.json for Remote MCP clients.");
  if (!checks.agent_card) recommendations.push("Publish A2A /.well-known/agent-card.json.");
  if (!checks.well_known_x402) recommendations.push("Publish /.well-known/x402 if monetizing endpoints via x402.");
  if (!checks.api_catalog) recommendations.push("Add RFC 9727 /.well-known/api-catalog.");
  if (blockedAiBots.length > 0) recommendations.push(`Review robots.txt disallow rules for AI crawlers: ${blockedAiBots.join(", ")}.`);

  const grade = score >= 85 ? "A" : score >= 70 ? "B" : score >= 50 ? "C" : score >= 30 ? "D" : "F";
  return {
    origin,
    agent_readiness_score: score,
    grade,
    checks,
    blocked_ai_crawlers: blockedAiBots,
    recommendations,
    latency_ms: Date.now() - start,
  };
}

export function normalizeGitHubRepoSlug(raw) {
  let s = String(raw || "").trim();
  if (!s) return null;
  if (/^https?:\/\/github\.com\//i.test(s)) {
    try {
      const u = new URL(s);
      const parts = u.pathname.split("/").filter(Boolean);
      if (parts.length < 2) return null;
      s = `${parts[0]}/${parts[1].replace(/\.git$/i, "")}`;
    } catch {
      return null;
    }
  }
  s = s.replace(/^\/+|\/+$/g, "").replace(/\.git$/i, "");
  if (!/^[A-Za-z0-9_.-]{1,100}\/[A-Za-z0-9_.-]{1,100}$/.test(s)) return null;
  if (s.includes("..")) return null;
  return s;
}

export async function runRepoLlmsSummary(repoInput, fetchFn, opts = {}) {
  const start = Date.now();
  const slug = normalizeGitHubRepoSlug(repoInput);
  if (!slug) throw new Error("INVALID_GITHUB_REPO: expected owner/name");
  const [owner, repo] = slug.split("/");

  const fetchRaw = async (pathUrl) => {
    try {
      const r = await safeFetchText(
        pathUrl,
        { method: "GET", headers: { "User-Agent": `x402-llm-web/${VERSION}`, Accept: "text/plain, application/vnd.github+json" } },
        fetchFn,
        opts
      );
      return r;
    } catch {
      return null;
    }
  };

  const [apiResp, headReadme] = await Promise.all([
    fetchRaw(`https://api.github.com/repos/${owner}/${repo}`),
    fetchRaw(`https://raw.githubusercontent.com/${owner}/${repo}/HEAD/README.md`),
  ]);

  let repoMeta = null;
  if (apiResp && apiResp.status === 200) {
    try {
      repoMeta = JSON.parse(apiResp.text);
    } catch {
      repoMeta = null;
    }
  }

  let readmeText = headReadme && headReadme.status === 200 ? headReadme.text : null;
  let readmeSource = readmeText ? `https://raw.githubusercontent.com/${owner}/${repo}/HEAD/README.md` : null;
  if (!readmeText) {
    const branches = [repoMeta?.default_branch, "main", "master"].filter((v, i, a) => v && a.indexOf(v) === i);
    for (const br of branches) {
      const r1 = await fetchRaw(`https://raw.githubusercontent.com/${owner}/${repo}/${br}/README.md`);
      if (r1 && r1.status === 200) {
        readmeText = r1.text;
        readmeSource = r1.finalUrl;
        break;
      }
      const r2 = await fetchRaw(`https://raw.githubusercontent.com/${owner}/${repo}/${br}/readme.md`);
      if (r2 && r2.status === 200) {
        readmeText = r2.text;
        readmeSource = r2.finalUrl;
        break;
      }
    }
  }

  if (!readmeText && !repoMeta) {
    throw new Error(`REPO_NOT_FOUND_OR_UNAVAILABLE:${slug}`);
  }

  // Strip prompt-injection lines & invisible Unicode from README
  let strippedInjections = 0;
  const cleanLines = [];
  const headings = [];
  const links = [];
  const seenLinks = new Set();
  const rawLines = String(readmeText || "")
    .replace(BIDI_ZERO_WIDTH_RE, "")
    .replace(/<!--[\s\S]*?-->/g, "")
    .split(/\r?\n/);

  for (const line of rawLines) {
    if (INJECTION_LINE_PATTERNS.some((p) => p.re.test(line))) {
      strippedInjections += 1;
      cleanLines.push("[REDACTED_PROMPT_INJECTION_LINE]");
      continue;
    }
    const hm = line.match(/^(#{1,3})\s+(.+)/);
    if (hm && headings.length < 25) {
      headings.push({ level: hm[1].length, text: hm[2].trim().slice(0, 120) });
    }
    for (const lm of line.matchAll(/\[([^\]]{2,80})\]\((https?:\/\/[^\s)]+)\)/g)) {
      if (!seenLinks.has(lm[2]) && links.length < 20) {
        seenLinks.add(lm[2]);
        links.push({ label: lm[1].trim(), url: lm[2] });
      }
    }
    cleanLines.push(line);
  }

  const description =
    (repoMeta && typeof repoMeta.description === "string" && repoMeta.description.trim()) ||
    cleanLines.find((l) => l.trim().length > 20 && !l.trim().startsWith("#") && !l.trim().startsWith("!["))?.trim().slice(0, 220) ||
    `Public GitHub repository ${slug}.`;

  const llmsLines = [
    `# ${slug}`,
    "",
    `> ${description}`,
    "",
    `- Repository: https://github.com/${slug}`,
    ...(repoMeta?.homepage ? [`- Homepage: ${repoMeta.homepage}`] : []),
    ...(repoMeta?.language ? [`- Primary Language: ${repoMeta.language}`] : []),
    ...(repoMeta?.license?.spdx_id ? [`- License: ${repoMeta.license.spdx_id}`] : []),
    ...(typeof repoMeta?.stargazers_count === "number" ? [`- Stars: ${repoMeta.stargazers_count}`] : []),
    ...(readmeSource ? [`- README Source: ${readmeSource}`] : []),
  ];
  if (headings.length > 0) {
    llmsLines.push("", "## Key Sections");
    for (const h of headings.slice(0, 15)) llmsLines.push(`- ${h.text}`);
  }
  if (links.length > 0) {
    llmsLines.push("", "## Key Links");
    for (const l of links.slice(0, 12)) llmsLines.push(`- [${l.label}](${l.url})`);
  }
  const excerpt = cleanLines.join("\n").trim().slice(0, 3200);
  if (excerpt) {
    llmsLines.push("", "## Sanitized README Excerpt", "", excerpt);
  }

  const llmsTxt = `${llmsLines.join("\n")}\n`;
  return {
    repo: slug,
    repo_url: `https://github.com/${slug}`,
    default_branch: repoMeta?.default_branch || "HEAD",
    stars: typeof repoMeta?.stargazers_count === "number" ? repoMeta.stargazers_count : null,
    language: repoMeta?.language || null,
    license: repoMeta?.license?.spdx_id || null,
    topics: Array.isArray(repoMeta?.topics) ? repoMeta.topics.slice(0, 10) : [],
    metadata_source: repoMeta ? "github_api_and_raw" : "raw_readme_fallback",
    headings_count: headings.length,
    links_count: links.length,
    stripped_injections: strippedInjections,
    est_tokens: Math.ceil(llmsTxt.length / 4),
    llms_txt: llmsTxt,
    latency_ms: Date.now() - start,
  };
}

function buildBazaarExtension(meta) {
  const queryProps = {};
  for (const [k, doc] of Object.entries(meta.paramDocs || {})) {
    queryProps[k] = { type: doc.type || "string", description: doc.description || k };
  }
  return {
    bazaar: {
      info: {
        title: meta.title,
        description: meta.description,
        input: meta.input,
        output: { type: "json", example: meta.outputExample },
      },
      schema: {
        $schema: "https://json-schema.org/draft/2020-12/schema",
        type: "object",
        properties: {
          input: {
            type: "object",
            properties: {
              type: { type: "string", const: "http" },
              method: { type: "string", enum: ["GET"] },
              queryParams: {
                type: "object",
                properties: queryProps,
                required: meta.requiredParams || [],
                additionalProperties: false,
              },
            },
            required: ["type", "method", "queryParams"],
          },
          output: { type: "object", properties: { type: { type: "string", const: "json" } } },
        },
        required: ["input"],
      },
    },
  };
}

function buildPaymentRequiredPayload(resourceUrl, meta) {
  const bazaarExt = buildBazaarExtension(meta);
  return {
    x402Version: 2,
    error: "Payment required via x402 v2 (Base Mainnet USDC)",
    resource: { url: resourceUrl, description: meta.description, mimeType: "application/json" },
    accepts: [
      {
        scheme: "exact",
        network: BASE_NETWORK,
        amount: meta.priceAtomic,
        asset: BASE_USDC,
        payTo: PAY_TO,
        maxTimeoutSeconds: 300,
        extra: { name: "USD Coin", version: "2", assetTransferMethod: "eip3009" },
      },
    ],
    extensions: bazaarExt,
  };
}

function paymentRequiredResponse(resourceUrl, meta) {
  const payload = buildPaymentRequiredPayload(resourceUrl, meta);
  return jsonResponse(payload, 402, {
    "PAYMENT-REQUIRED": encodeBase64Json(payload),
    "X-Payment-Required": "x402",
  });
}

function mcpPaymentRequiredResponse(id, resourceUrl, meta, params = {}) {
  const payload = buildPaymentRequiredPayload(resourceUrl, meta);
  const useMcpV2 = Boolean(params && params._meta && params._meta["x402/mcp-v2"] === true);
  return jsonResponse(
    {
      jsonrpc: "2.0",
      id,
      result: {
        isError: true,
        content: [{ type: "text", text: JSON.stringify(payload) }],
        structuredContent: payload,
      },
    },
    useMcpV2 ? 200 : 402,
    {
      "PAYMENT-REQUIRED": encodeBase64Json(payload),
      "X-Payment-Required": "x402",
    }
  );
}

const _ED25519_PKCS8_PREFIX = new Uint8Array([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
  0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
]);
let _payAiJwtCache = { keyId: "", token: "", exp: 0 };

function _toBase64Url(bytes) {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function _decodeEd25519Pkcs8(rawSecret) {
  const s = String(rawSecret || "").trim();
  if (!s) return null;
  let bytes;
  if (s.includes("BEGIN PRIVATE KEY")) {
    const b64 = s.replace(/-----[^-]+-----/g, "").replace(/\s+/g, "");
    const bin = atob(b64);
    bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
  } else if (/^(?:0x)?[0-9a-fA-F]{64}(?:[0-9a-fA-F]{64})?$/.test(s)) {
    const h = s.startsWith("0x") ? s.slice(2) : s;
    bytes = new Uint8Array(h.length / 2);
    for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(h.slice(i * 2, i * 2 + 2), 16);
  } else {
    const norm = s.replace(/-/g, "+").replace(/_/g, "/");
    const pad = norm + "=".repeat((4 - (norm.length % 4)) % 4);
    const bin = atob(pad);
    bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
  }
  if (bytes.length === 32 || bytes.length === 64) {
    const out = new Uint8Array(48);
    out.set(_ED25519_PKCS8_PREFIX, 0);
    out.set(bytes.subarray(0, 32), 16);
    return out;
  }
  return bytes;
}

export async function buildPayAiAuthHeader(env, facUrl) {
  if (!env || !env.PAYAI_API_KEY_ID || !env.PAYAI_API_KEY_SECRET) return null;
  let host = "";
  try {
    host = new URL(String(facUrl || "")).hostname.toLowerCase();
  } catch {
    return null;
  }
  if (host !== "facilitator.payai.network" && !host.endsWith(".payai.network")) return null;
  const keyId = String(env.PAYAI_API_KEY_ID).trim();
  const now = Math.floor(Date.now() / 1000);
  if (_payAiJwtCache.keyId === keyId && _payAiJwtCache.token && _payAiJwtCache.exp - now > 30) {
    return `Bearer ${_payAiJwtCache.token}`;
  }
  try {
    const pkcs8 = _decodeEd25519Pkcs8(env.PAYAI_API_KEY_SECRET);
    if (!pkcs8 || !globalThis.crypto || !globalThis.crypto.subtle) return null;
    const cryptoKey = await globalThis.crypto.subtle.importKey(
      "pkcs8",
      pkcs8,
      { name: "Ed25519" },
      false,
      ["sign"]
    );
    const enc = new TextEncoder();
    const exp = now + 120;
    const jti = typeof globalThis.crypto.randomUUID === "function"
      ? globalThis.crypto.randomUUID()
      : `${now}-${Math.random().toString(16).slice(2)}`;
    const hB64 = _toBase64Url(enc.encode(JSON.stringify({ alg: "EdDSA", typ: "JWT", kid: keyId })));
    const pB64 = _toBase64Url(enc.encode(JSON.stringify({ sub: keyId, iss: "payai-merchant", iat: now, exp, jti })));
    const signingInput = `${hB64}.${pB64}`;
    const sigBuf = await globalThis.crypto.subtle.sign("Ed25519", cryptoKey, enc.encode(signingInput));
    const token = `${signingInput}.${_toBase64Url(new Uint8Array(sigBuf))}`;
    _payAiJwtCache = { keyId, token, exp };
    return `Bearer ${token}`;
  } catch {
    return null;
  }
}

async function settleWithSingleFacilitator(facUrl, body, fetchFn, env = null) {
  const headers = { "Content-Type": "application/json" };
  const authHeader = await buildPayAiAuthHeader(env, facUrl);
  if (authHeader) headers["Authorization"] = authHeader;
  let vResp;
  try {
    vResp = await fetchFn(`${facUrl}/verify`, { method: "POST", headers, body: JSON.stringify(body) });
  } catch (err) {
    return { ok: false, stage: "verify_network", retryable: true, detail: String(err) };
  }
  if (!vResp.ok) {
    const txt = await vResp.text();
    const retryable = vResp.status === 429 || vResp.status >= 500 || txt.includes("free_tier_exhausted");
    return { ok: false, stage: "verify", retryable, detail: txt };
  }
  const vJson = await vResp.json();
  if (!vJson.isValid && !vJson.valid) {
    return { ok: false, stage: "verify_rejected", retryable: JSON.stringify(vJson).includes("free_tier_exhausted"), detail: vJson };
  }

  let sResp;
  try {
    sResp = await fetchFn(`${facUrl}/settle`, { method: "POST", headers, body: JSON.stringify(body) });
  } catch (err) {
    return { ok: false, stage: "settle_network", retryable: true, detail: String(err) };
  }
  if (!sResp.ok) {
    const txt = await sResp.text();
    const retryable = sResp.status === 429 || sResp.status >= 500 || txt.includes("free_tier_exhausted");
    return { ok: false, stage: "settle", retryable, detail: txt };
  }
  const sJson = await sResp.json();
  if (sJson.success === false) {
    return { ok: false, stage: "settle_rejected", retryable: JSON.stringify(sJson).includes("free_tier_exhausted"), detail: sJson };
  }
  return { ok: true, facilitator: facUrl, detail: sJson };
}

export async function verifyAndSettle(paymentInput, resourceUrl, meta, facilitatorUrl, fetchFn, fallbackUrl = FALLBACK_FACILITATOR, env = null) {
  let paymentPayload;
  if (typeof paymentInput === "object" && paymentInput !== null && !Array.isArray(paymentInput)) {
    paymentPayload = paymentInput;
  } else if (typeof paymentInput === "string") {
    try {
      paymentPayload = decodeBase64Json(paymentInput);
    } catch {
      try {
        paymentPayload = JSON.parse(paymentInput);
      } catch {
        return { ok: false, stage: "decode", detail: "Malformed base64 PAYMENT-SIGNATURE header" };
      }
    }
  } else {
    return { ok: false, stage: "decode", detail: "Unsupported x402 payment payload" };
  }

  const paymentRequirements = buildPaymentRequiredPayload(resourceUrl, meta).accepts[0];
  const serverExtensions = buildBazaarExtension(meta);
  const body = { x402Version: 2, paymentPayload, paymentRequirements, serverExtensions };

  const primary = await settleWithSingleFacilitator(facilitatorUrl, body, fetchFn, env);
  if (primary.ok || !primary.retryable || !fallbackUrl || fallbackUrl === facilitatorUrl) {
    return primary;
  }
  return settleWithSingleFacilitator(fallbackUrl, body, fetchFn, env);
}

function buildOpenApiSpec(origin) {
  const makePaidGetOp = (operationId, meta) => ({
    get: {
      operationId,
      summary: meta.title,
      description: meta.description,
      "x-payment-info": {
        protocols: ["x402"],
        price: { mode: "fixed", currency: "USD", amount: meta.priceUsd },
      },
      parameters: Object.entries(meta.paramDocs || {}).map(([name, doc]) => ({
        name,
        in: "query",
        required: (meta.requiredParams || []).includes(name),
        description: doc.description || name,
        schema: { type: doc.type || "string" },
        ...(meta.input && meta.input.queryParams && meta.input.queryParams[name] !== undefined
          ? { example: String(meta.input.queryParams[name]) }
          : {}),
      })),
      responses: {
        "200": {
          description: "Paid clean-web result (includes PAYMENT-RESPONSE header)",
          headers: {
            "PAYMENT-RESPONSE": { description: "Base64-encoded x402 v2 settlement receipt", schema: { type: "string" } },
          },
          content: { "application/json": { schema: { type: "object" }, example: meta.outputExample } },
        },
        "402": {
          description: "Payment Required (x402 v2 Base Mainnet USDC; includes PAYMENT-REQUIRED header)",
          headers: {
            "PAYMENT-REQUIRED": { description: "Base64-encoded x402 v2 payment requirements", schema: { type: "string" } },
          },
          content: { "application/json": { schema: { type: "object" } } },
        },
      },
    },
  });

  return {
    openapi: "3.1.0",
    info: {
      title: "x402 LLM Web",
      version: VERSION,
      description: SERVER_DESCRIPTION,
    },
    servers: [{ url: origin }],
    paths: {
      "/health": {
        get: {
          operationId: "getHealth",
          summary: "Service health and x402 payment configuration",
          responses: {
            "200": {
              description: "Service health status",
              content: { "application/json": { schema: { type: "object" } } },
            },
          },
        },
      },
      "/v1/web/robots-llms": {
        get: {
          operationId: "inspectRobotsLlms",
          summary: "Free robots.txt AI crawler & /llms.txt inspector",
          parameters: [
            {
              name: "url",
              in: "query",
              required: true,
              description: "Public HTTPS origin or URL",
              schema: { type: "string" },
            },
          ],
          responses: {
            "200": {
              description: "Robots AI crawler & llms.txt summary",
              content: { "application/json": { schema: { type: "object" } } },
            },
          },
        },
      },
      "/v1/web/clean-markdown": makePaidGetOp("fetchCleanMarkdown", BAZAAR_META.cleanMarkdown),
      "/v1/web/generate-llms-txt": makePaidGetOp("generateLlmsTxt", BAZAAR_META.generateLlmsTxt),
      "/v1/web/agent-readiness": makePaidGetOp("auditAgentReadiness", BAZAAR_META.auditAgentReadiness),
      "/v1/web/repo-llms-summary": makePaidGetOp("generateRepoLlmsTxt", BAZAAR_META.repoLlmsSummary),
    },
  };
}

function buildServerCard(origin) {
  return {
    $schema: "https://static.modelcontextprotocol.io/schemas/v1/server-card.schema.json",
    name: "io.github.importecuadorsa-maker/x402-llm-web",
    title: "x402 LLM Web",
    version: VERSION,
    description: SERVER_DESCRIPTION,
    websiteUrl: origin,
    remotes: [{ type: "streamable-http", url: `${origin}/mcp` }],
  };
}

function buildAgentCard(origin) {
  return {
    name: "x402 LLM Web",
    description: SERVER_DESCRIPTION,
    url: origin,
    version: VERSION,
    protocolVersion: "1.0.0",
    capabilities: { streaming: false, pushNotifications: false },
    defaultInputModes: ["application/json"],
    defaultOutputModes: ["application/json"],
    skills: [
      {
        id: "fetch-clean-markdown",
        name: "Clean Web-to-Markdown Extractor",
        description: BAZAAR_META.cleanMarkdown.description,
        tags: ["markdown", "web-reader", "prompt-injection", "llm", "x402"],
      },
      {
        id: "generate-llms-txt",
        name: "Automated llms.txt Generator",
        description: BAZAAR_META.generateLlmsTxt.description,
        tags: ["llms.txt", "indexing", "documentation", "x402"],
      },
      {
        id: "audit-agent-readiness",
        name: "Site AI Agent-Readiness Auditor",
        description: BAZAAR_META.auditAgentReadiness.description,
        tags: ["agent-readiness", "mcp", "openapi", "x402"],
      },
      {
        id: "generate-repo-llms-txt",
        name: "GitHub Repository to llms.txt Quick Digest",
        description: BAZAAR_META.repoLlmsSummary.description,
        tags: ["github", "llms.txt", "repo", "documentation", "x402"],
      },
    ],
  };
}

async function handleMcpPost(request, env, facilitatorUrl, fetchFn) {
  let msg;
  try {
    msg = await request.json();
  } catch {
    return jsonResponse({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } }, 400);
  }
  const id = msg?.id ?? null;
  const method = msg?.method;
  const opts = { allowHttp: env?.ALLOW_HTTP_TESTS === "1" };

  if (method === "initialize") {
    return jsonResponse({
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: "2025-11-25",
        capabilities: { tools: {} },
        serverInfo: { name: "x402-llm-web", version: VERSION },
      },
    });
  }
  if (method === "notifications/initialized") {
    return new Response(null, { status: 204, headers: CORS_HEADERS });
  }
  if (method === "tools/list") {
    return jsonResponse({ jsonrpc: "2.0", id, result: { tools: MCP_TOOLS } });
  }
  if (method === "tools/call") {
    const params = msg.params || {};
    const toolName = params.name;
    const args = params.arguments || {};

    if (toolName === "inspect_robots_llms") {
      try {
        const data = await runInspectRobotsLlms(args.url, fetchFn, opts);
        return jsonResponse({ jsonrpc: "2.0", id, result: { content: [{ type: "text", text: JSON.stringify(data, null, 2) }], structuredContent: data } });
      } catch (err) {
        return jsonResponse({ jsonrpc: "2.0", id, error: { code: -32000, message: String(err) } }, 400);
      }
    }

    const metaMap = {
      fetch_clean_markdown: BAZAAR_META.cleanMarkdown,
      generate_llms_txt: BAZAAR_META.generateLlmsTxt,
      audit_agent_readiness: BAZAAR_META.auditAgentReadiness,
      generate_repo_llms_txt: BAZAAR_META.repoLlmsSummary,
    };
    const meta = metaMap[toolName];
    if (!meta) {
      return jsonResponse({ jsonrpc: "2.0", id, error: { code: -32601, message: `Unknown tool: ${toolName}` } }, 404);
    }

    if (toolName === "generate_repo_llms_txt") {
      if (!normalizeGitHubRepoSlug(args.repo)) {
        return jsonResponse({ jsonrpc: "2.0", id, error: { code: -32602, message: "Invalid repo parameter: expected owner/name or GitHub URL" } }, 400);
      }
    } else {
      const urlCheck = isSafePublicHttpsUrl(args.url, opts);
      if (!urlCheck.ok) {
        return jsonResponse({ jsonrpc: "2.0", id, error: { code: -32602, message: `Invalid or unsafe target url: ${urlCheck.reason}` } }, 400);
      }
    }

    const paymentInput =
      (params._meta && params._meta["x402/payment"]) ||
      request.headers.get("PAYMENT-SIGNATURE") ||
      request.headers.get("X-PAYMENT") ||
      (params._meta && params._meta.x402Payment) ||
      args._x402_payment;

    const resourceUrl = `${new URL(request.url).origin}/mcp#${toolName}`;
    if (!paymentInput) {
      return mcpPaymentRequiredResponse(id, resourceUrl, meta, params);
    }

    const fallbackUrl = (env && env.X402_FALLBACK_FACILITATOR) || FALLBACK_FACILITATOR;
    const settlement = await verifyAndSettle(paymentInput, resourceUrl, meta, facilitatorUrl, fetchFn, fallbackUrl, env);
    if (!settlement.ok) {
      return jsonResponse({ jsonrpc: "2.0", id, error: { code: 402, message: "Invalid or unsettled x402 payment", data: settlement.detail } }, 402);
    }

    try {
      const out =
        toolName === "fetch_clean_markdown"
          ? await runCleanMarkdown(args.url, fetchFn, opts)
          : toolName === "generate_llms_txt"
            ? await runGenerateLlmsTxt(args.url, fetchFn, opts)
            : toolName === "generate_repo_llms_txt"
              ? await runRepoLlmsSummary(args.repo, fetchFn, opts)
              : await runAuditAgentReadiness(args.url, fetchFn, opts);
      const paymentResponseMeta = { success: true, network: BASE_NETWORK, settlement: settlement.detail };
      return jsonResponse(
        {
          jsonrpc: "2.0",
          id,
          result: {
            content: [{ type: "text", text: JSON.stringify(out, null, 2) }],
            structuredContent: out,
            _meta: { "x402/payment-response": paymentResponseMeta },
          },
        },
        200,
        { "PAYMENT-RESPONSE": encodeBase64Json(paymentResponseMeta) }
      );
    } catch (err) {
      return jsonResponse({ jsonrpc: "2.0", id, error: { code: -32000, message: String(err) } }, 502);
    }
  }
  return jsonResponse({ jsonrpc: "2.0", id, error: { code: -32601, message: `Method not found: ${method}` } }, 404);
}

export async function handleRequest(request, env = {}, fetchFn = fetch) {
  if (request.method === "OPTIONS") {
    return new Response(null, { status: 204, headers: CORS_HEADERS });
  }

  const url = new URL(request.url);
  const facilitatorUrl = (env && env.X402_FACILITATOR_URL) || DEFAULT_FACILITATOR;
  const fallbackUrl = (env && env.X402_FALLBACK_FACILITATOR) || FALLBACK_FACILITATOR;
  const opts = { allowHttp: env?.ALLOW_HTTP_TESTS === "1" };

  if (url.pathname === "/health") {
    return jsonResponse({
      status: "ok",
      service: "x402-llm-web",
      version: VERSION,
      x402Version: 2,
      mcpEndpoint: `${url.origin}/mcp`,
      network: BASE_NETWORK,
      payTo: PAY_TO,
    });
  }

  if (url.pathname === "/llms.txt") {
    const llms = [
      "# x402 LLM Web",
      "",
      "> Paid Remote MCP Server & Clean-Web / llms.txt / Agent-Readiness Auditor (`eip155:8453`, Base Mainnet USDC).",
      "",
      `- Remote MCP (Streamable HTTP): ${url.origin}/mcp`,
      `- Free robots.txt & llms.txt Inspector: ${url.origin}/v1/web/robots-llms?url=https://example.com`,
      `- Paid Clean Markdown Extractor ($0.005 USDC): ${url.origin}/v1/web/clean-markdown?url=https://example.com`,
      `- Paid GitHub Repo-to-llms.txt Quick Digest ($0.004 USDC): ${url.origin}/v1/web/repo-llms-summary?repo=modelcontextprotocol/servers`,
      `- Paid llms.txt Generator ($0.015 USDC): ${url.origin}/v1/web/generate-llms-txt?url=https://example.com`,
      `- Paid Agent-Readiness Auditor ($0.025 USDC): ${url.origin}/v1/web/agent-readiness?url=https://example.com`,
      `- Discovery Manifest: ${url.origin}/.well-known/x402.json`,
      `- x402 Resource Index: ${url.origin}/.well-known/x402`,
      `- OpenAPI 3.1 Spec: ${url.origin}/openapi.json`,
      `- MCP Server Card: ${url.origin}/.well-known/mcp/server-card.json`,
      `- A2A Agent Card: ${url.origin}/.well-known/agent-card.json`,
    ].join("\n");
    return new Response(llms, { status: 200, headers: { "Content-Type": "text/plain; charset=utf-8", ...CORS_HEADERS } });
  }

  if (url.pathname === "/.well-known/x402" && request.method === "GET") {
    return jsonResponse({
      version: 1,
      resources: [
        `${url.origin}/v1/web/clean-markdown`,
        `${url.origin}/v1/web/generate-llms-txt`,
        `${url.origin}/v1/web/agent-readiness`,
        `${url.origin}/v1/web/repo-llms-summary`,
      ],
      instructions: `x402 v2 Base Mainnet (${BASE_NETWORK}) USDC clean web-to-Markdown extractor, llms.txt generator & agent-readiness auditor. Send GET requests to any resource above to receive HTTP 402 with PAYMENT-REQUIRED, inspect ${url.origin}/openapi.json, or connect via Streamable HTTP MCP at ${url.origin}/mcp.`,
    });
  }

  if (url.pathname === "/openapi.json" && request.method === "GET") {
    return jsonResponse(buildOpenApiSpec(url.origin));
  }

  if ((url.pathname === "/.well-known/mcp/server-card.json" || url.pathname === "/mcp/server-card") && request.method === "GET") {
    return jsonResponse(buildServerCard(url.origin));
  }

  if (url.pathname === "/.well-known/agent-card.json" && request.method === "GET") {
    return jsonResponse(buildAgentCard(url.origin));
  }

  if (url.pathname === "/.well-known/mcp.json") {
    return jsonResponse({
      name: "x402-llm-web",
      version: VERSION,
      transport: "streamable-http",
      url: `${url.origin}/mcp`,
      payment: { protocol: "x402", version: 2, network: BASE_NETWORK, asset: BASE_USDC, payTo: PAY_TO },
      tools: MCP_TOOLS,
    });
  }

  if (url.pathname === "/" || url.pathname === "/.well-known/x402.json" || url.pathname === "/.well-known/agent.json") {
    return jsonResponse({
      name: "x402-llm-web",
      version: VERSION,
      x402Version: 2,
      description: SERVER_DESCRIPTION,
      network: BASE_NETWORK,
      asset: BASE_USDC,
      payTo: PAY_TO,
      mcp_url: `${url.origin}/mcp`,
      bazaarDiscoverable: true,
      endpoints: [
        { method: "GET", path: "/v1/web/robots-llms", query: { url: "https://..." }, price_usdc: "0", description: "Free robots.txt AI crawler & llms.txt inspector." },
        { method: "GET", path: "/v1/web/clean-markdown", query: { url: "https://..." }, price_usdc: BAZAAR_META.cleanMarkdown.priceUsd, description: BAZAAR_META.cleanMarkdown.description },
        { method: "GET", path: "/v1/web/repo-llms-summary", query: { repo: "owner/name" }, price_usdc: BAZAAR_META.repoLlmsSummary.priceUsd, description: BAZAAR_META.repoLlmsSummary.description },
        { method: "GET", path: "/v1/web/generate-llms-txt", query: { url: "https://..." }, price_usdc: BAZAAR_META.generateLlmsTxt.priceUsd, description: BAZAAR_META.generateLlmsTxt.description },
        { method: "GET", path: "/v1/web/agent-readiness", query: { url: "https://..." }, price_usdc: BAZAAR_META.auditAgentReadiness.priceUsd, description: BAZAAR_META.auditAgentReadiness.description },
        { method: "POST", path: "/mcp", description: "Streamable HTTP MCP server (free tools/list + x402-gated paid tools/call)." },
      ],
    });
  }

  if (url.pathname === "/mcp") {
    if (request.method === "POST") {
      return handleMcpPost(request, env, facilitatorUrl, fetchFn);
    }
    return jsonResponse(
      { error: "Method Not Allowed", allowed: ["POST", "OPTIONS"] },
      405,
      { Allow: "POST, OPTIONS" }
    );
  }

  if (url.pathname === "/v1/web/robots-llms" && request.method === "GET") {
    const targetUrl = url.searchParams.get("url");
    const urlCheck = isSafePublicHttpsUrl(targetUrl, opts);
    if (!urlCheck.ok) {
      return jsonResponse({ error: `Invalid or unsafe target url: ${urlCheck.reason}` }, 400);
    }
    try {
      return jsonResponse(await runInspectRobotsLlms(targetUrl, fetchFn, opts));
    } catch (err) {
      return jsonResponse({ error: String(err) }, 502);
    }
  }

  if (url.pathname === "/v1/web/repo-llms-summary" && request.method === "GET") {
    const repoParam = url.searchParams.get("repo");
    const canonicalResourceUrl = `${url.origin}${url.pathname}`;
    const paymentHeader = request.headers.get("PAYMENT-SIGNATURE") || request.headers.get("X-PAYMENT");

    if (!paymentHeader) {
      if (repoParam !== null && repoParam !== "" && !normalizeGitHubRepoSlug(repoParam)) {
        return jsonResponse({ error: "Invalid repo parameter: expected owner/name or https://github.com/owner/name" }, 400);
      }
      return paymentRequiredResponse(canonicalResourceUrl, BAZAAR_META.repoLlmsSummary);
    }

    if (!normalizeGitHubRepoSlug(repoParam)) {
      return jsonResponse({ error: "Invalid repo parameter: expected owner/name or https://github.com/owner/name" }, 400);
    }

    const settlement = await verifyAndSettle(paymentHeader, canonicalResourceUrl, BAZAAR_META.repoLlmsSummary, facilitatorUrl, fetchFn, fallbackUrl, env);
    if (!settlement.ok) {
      return jsonResponse({ error: "Invalid or unsettled x402 payment", detail: settlement.detail }, 402);
    }

    try {
      const result = await runRepoLlmsSummary(repoParam, fetchFn, opts);
      return jsonResponse({ paid: true, result }, 200, {
        "PAYMENT-RESPONSE": encodeBase64Json({ success: true, network: BASE_NETWORK, settlement: settlement.detail }),
      });
    } catch (err) {
      return jsonResponse({ error: `Upstream GitHub repo fetch failed: ${String(err)}` }, 502);
    }
  }

  const paidRoutes = {
    "/v1/web/clean-markdown": { meta: BAZAAR_META.cleanMarkdown, execute: (u) => runCleanMarkdown(u, fetchFn, opts) },
    "/v1/web/generate-llms-txt": { meta: BAZAAR_META.generateLlmsTxt, execute: (u) => runGenerateLlmsTxt(u, fetchFn, opts) },
    "/v1/web/agent-readiness": { meta: BAZAAR_META.auditAgentReadiness, execute: (u) => runAuditAgentReadiness(u, fetchFn, opts) },
  };

  const route = paidRoutes[url.pathname];
  if (route && request.method === "GET") {
    const targetUrl = url.searchParams.get("url");
    const canonicalResourceUrl = `${url.origin}${url.pathname}`;
    const paymentHeader = request.headers.get("PAYMENT-SIGNATURE") || request.headers.get("X-PAYMENT");

    if (!paymentHeader) {
      if (targetUrl !== null && targetUrl !== "") {
        const urlCheck = isSafePublicHttpsUrl(targetUrl, opts);
        if (!urlCheck.ok) {
          return jsonResponse({ error: `Invalid or unsafe target url: ${urlCheck.reason}` }, 400);
        }
      }
      return paymentRequiredResponse(canonicalResourceUrl, route.meta);
    }

    const urlCheck = isSafePublicHttpsUrl(targetUrl, opts);
    if (!urlCheck.ok) {
      return jsonResponse({ error: `Invalid or unsafe target url: ${urlCheck.reason}` }, 400);
    }

    const settlement = await verifyAndSettle(paymentHeader, canonicalResourceUrl, route.meta, facilitatorUrl, fetchFn, fallbackUrl, env);
    if (!settlement.ok) {
      return jsonResponse({ error: "Invalid or unsettled x402 payment", detail: settlement.detail }, 402);
    }

    try {
      const result = await route.execute(targetUrl);
      return jsonResponse({ paid: true, result }, 200, {
        "PAYMENT-RESPONSE": encodeBase64Json({ success: true, network: BASE_NETWORK, settlement: settlement.detail }),
      });
    } catch (err) {
      return jsonResponse({ error: `Upstream target fetch failed: ${String(err)}` }, 502);
    }
  }

  return jsonResponse({ error: "Not Found" }, 404);
}

export default {
  async fetch(request, env) {
    return handleRequest(request, env);
  },
};
