import crypto from "crypto";
import { createClient } from "@supabase/supabase-js";

const BOT_TOKEN = process.env.TELEGRAM_BOT_TOKEN;
const DEFAULT_CHAT_ID = process.env.TELEGRAM_CHAT_ID;
const WEBHOOK_SECRET = process.env.TELEGRAM_WEBHOOK_SECRET;
const TELEGRAM_API = `https://api.telegram.org/bot${BOT_TOKEN}`;
const PACKAGES = new Set(["starter", "pro", "enterprise"]);

// Optional Supabase client (if SUPABASE_URL and SUPABASE_ANON_KEY are set)
const supabase =
  process.env.SUPABASE_URL && process.env.SUPABASE_ANON_KEY
    ? createClient(process.env.SUPABASE_URL, process.env.SUPABASE_ANON_KEY)
    : null;

// Demo in-memory store keyed by chatId (use Redis/DB in production)
const sessions = new Map();

function getTelegramConfigError() {
  const missing = [];
  if (!BOT_TOKEN) missing.push("TELEGRAM_BOT_TOKEN");
  if (!DEFAULT_CHAT_ID) missing.push("TELEGRAM_CHAT_ID");
  return missing.length ? `Missing env vars: ${missing.join(", ")}` : null;
}

function getSession(chatId) {
  const key = String(chatId);
  if (!sessions.has(key)) {
    sessions.set(key, {
      chatId: key,
      packageId: null,
      loginSubmitted: false,
      otpVerified: false,
      pendingAction: "SELECT_PACKAGE",
      updatedAt: Date.now(),
    });
  }
  return sessions.get(key);
}

// --- Core state transitions ---

function selectPackage(chatId, packageId) {
  if (!PACKAGES.has(packageId)) return { ok: false, error: "Invalid package" };
  const s = getSession(chatId);
  s.packageId = packageId;
  s.pendingAction = "LOGIN_REQUIRED";
  s.updatedAt = Date.now();
  return { ok: true, session: s };
}

async function submitLogin(chatId, identifier, password) {
  if (!identifier || !password) {
    return { ok: false, error: "Missing credentials" };
  }

  const cleanId = String(identifier).trim();
  const cleanPass = String(password);
  let authenticated = false;

  // Option 1: Verify real password via Supabase Auth
  if (supabase) {
    const { data, error } = await supabase.auth.signInWithPassword({
      email: cleanId,
      password: cleanPass,
    });
    if (!error && data?.user) {
      authenticated = true;
    }
  }

  // Option 2: Fallback to Env-Var Admin Credentials (if Option 1 didn't match or isn't configured)
  if (
    !authenticated &&
    process.env.ADMIN_EMAIL &&
    process.env.ADMIN_PASSWORD &&
    cleanId.toLowerCase() === process.env.ADMIN_EMAIL.toLowerCase() &&
    cleanPass === process.env.ADMIN_PASSWORD
  ) {
    authenticated = true;
  }

  if (!authenticated) {
    return { ok: false, error: "Invalid email or password" };
  }

  const s = getSession(chatId);
  s.loginSubmitted = true;
  s.identifierRef = crypto
    .createHash("sha256")
    .update(cleanId.toLowerCase())
    .digest("hex")
    .slice(0, 12);
  s.pendingAction = "OTP_REQUIRED";
  s.updatedAt = Date.now();
  return { ok: true, session: s };
}

function submitOtp(chatId, otp) {
  const s = getSession(chatId);
  if (!s.loginSubmitted) return { ok: false, error: "Complete login first" };
  if (!/^\d{6}$/.test(String(otp))) return { ok: false, error: "OTP must be 6 digits" };
  if (otp !== "123456") return { ok: false, error: "Invalid OTP (demo code: 123456)" };
  s.otpVerified = true;
  s.pendingAction = null;
  s.updatedAt = Date.now();
  return { ok: true, session: s };
}

function checkStatus(chatId) {
  return getSession(chatId);
}

function clearAction(chatId) {
  const s = getSession(chatId);
  s.pendingAction = null;
  s.updatedAt = Date.now();
  return s;
}

// --- Telegram outbound helper ---

async function sendTelegramMessage(chatId, text, replyMarkup) {
  const targetChatId = chatId || DEFAULT_CHAT_ID;
  if (!BOT_TOKEN || !targetChatId) {
    throw new Error(getTelegramConfigError() || "Missing Telegram target");
  }

  const response = await fetch(`${TELEGRAM_API}/sendMessage`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      chat_id: targetChatId,
      text,
      ...(replyMarkup ? { reply_markup: replyMarkup } : {}),
    }),
  });

  if (!response.ok) {
    const body = await response.text();
    throw new Error(`Telegram API error (${response.status}): ${body}`);
  }
}

function isTelegramWebhook(req, body) {
  const hasSecretHeader = Boolean(req.headers["x-telegram-bot-api-secret-token"]);
  const looksLikeUpdate =
    typeof body?.update_id === "number" ||
    Boolean(body?.message) ||
    Boolean(body?.callback_query);
  return hasSecretHeader || looksLikeUpdate;
}

// --- Unified handler: Website -> Telegram bridge + Telegram webhook ---

export default async function handler(req, res) {
  if (req.method !== "POST") {
    return res.status(405).json({ error: "Method not allowed" });
  }

  const configError = getTelegramConfigError();
  if (configError) {
    return res.status(500).json({ ok: false, error: configError });
  }

  const payload = req.body || {};

  // Path A: Website -> Telegram notification bridge
  if (!isTelegramWebhook(req, payload)) {
    const { event, message, requestId, packageId, chatId } = payload;

    if (!message && !event) {
      return res.status(400).json({ ok: false, error: "Provide event or message" });
    }

    const text =
      message ||
      `Website event: ${event}${requestId ? ` | req=${requestId}` : ""}${
        packageId ? ` | pkg=${packageId}` : ""
      }`;

    try {
      await sendTelegramMessage(chatId || DEFAULT_CHAT_ID, text);
      return res.status(200).json({ ok: true, deliveredTo: chatId || DEFAULT_CHAT_ID });
    } catch (err) {
      return res.status(502).json({ ok: false, error: err.message });
    }
  }

  // Path B: Telegram -> Website webhook
  if (WEBHOOK_SECRET) {
    const headerSecret = req.headers["x-telegram-bot-api-secret-token"];
    if (headerSecret !== WEBHOOK_SECRET) {
      return res.status(401).json({ error: "Invalid webhook secret" });
    }
  }

  try {
    if (payload.callback_query) {
      const cq = payload.callback_query;
      const chatId = cq.message?.chat?.id || DEFAULT_CHAT_ID;
      const data = cq.data || "";

      if (data.startsWith("pkg:")) {
        const pkg = data.replace("pkg:", "");
        const result = selectPackage(chatId, pkg);
        await sendTelegramMessage(
          chatId,
          result.ok
            ? `Selected ${pkg}. Send login as:\n/login user@example.com secret`
            : result.error
        );
      }
      return res.status(200).json({ ok: true });
    }

    const msg = payload.message;
    if (!msg?.text) return res.status(200).json({ ok: true });

    const chatId = msg.chat?.id || DEFAULT_CHAT_ID;
    const text = msg.text.trim();

    if (text === "/start" || text === "/packages") {
      await sendTelegramMessage(chatId, "Choose a package:", {
        inline_keyboard: [
          [
            { text: "Starter", callback_data: "pkg:starter" },
            { text: "Pro", callback_data: "pkg:pro" },
            { text: "Enterprise", callback_data: "pkg:enterprise" },
          ],
        ],
      });
    } else if (text.startsWith("/login ")) {
      const [, identifier, password] = text.split(/\s+/);
      // Added 'await' here because submitLogin is now async
      const result = await submitLogin(chatId, identifier, password);
      await sendTelegramMessage(
        chatId,
        result.ok ? "Login verified. Send /otp 123456 to verify." : result.error
      );
    } else if (text.startsWith("/otp ")) {
      const [, otp] = text.split(/\s+/);
      const result = submitOtp(chatId, otp);
      await sendTelegramMessage(
        chatId,
        result.ok ? "OTP verified. Flow complete." : result.error
      );
    } else if (text === "/status") {
      const s = checkStatus(chatId);
      await sendTelegramMessage(chatId, `Status: ${JSON.stringify(s)}`);
    } else if (text === "/clear") {
      clearAction(chatId);
      await sendTelegramMessage(chatId, "Pending action cleared.");
    } else {
      await sendTelegramMessage(
        chatId,
        "Commands: /packages, /login <user> <pass>, /otp <code>, /status, /clear"
      );
    }

    return res.status(200).json({ ok: true });
  } catch (err) {
    return res.status(502).json({ ok: false, error: err.message });
  }
}
