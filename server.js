const express = require("express");
const crypto = require("crypto");
const path = require("path");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const { createClient } = require("@supabase/supabase-js");

const E = process.env;
["SUPABASE_URL", "SUPABASE_SERVICE_KEY", "JWT_SECRET", "PAYSTACK_SECRET_KEY", "SITE_URL", "PRICE_PESEWAS"]
  .forEach(function (k) { if (!E[k]) console.warn("Missing environment variable: " + k); });

const db = createClient(E.SUPABASE_URL || "http://localhost", E.SUPABASE_SERVICE_KEY || "missing");
const DAY = 864e5, TRIAL_DAYS = 7, PLAN_DAYS = 30;
const digits = function (s) { return String(s || "").replace(/\D/g, ""); };
const sign = function (u) { return jwt.sign({ uid: u.id }, E.JWT_SECRET, { expiresIn: "30d" }); };

function status(u) {
  const now = Date.now();
  if (u.access_until && new Date(u.access_until) > now) return "active";
  if (new Date(u.trial_ends_at) > now) return "trial";
  return "expired";
}
function pub(u) {
  return { name: u.name, email: u.email, status: status(u), trialEndsAt: u.trial_ends_at, accessUntil: u.access_until };
}
async function paystack(p, opts) {
  const r = await fetch("https://api.paystack.co" + p, Object.assign({
    headers: { Authorization: "Bearer " + E.PAYSTACK_SECRET_KEY, "Content-Type": "application/json" }
  }, opts));
  return r.json();
}

// Confirms a payment with Paystack, then adds 30 days. Safe to call more than once.
async function applyPayment(reference) {
  const { data: pay } = await db.from("payments").select().eq("reference", reference).maybeSingle();
  if (!pay || pay.status === "success") return;
  const v = await paystack("/transaction/verify/" + encodeURIComponent(reference));
  if (!v.status || !v.data || v.data.status !== "success" || v.data.amount < pay.amount || v.data.currency !== "GHS") return;
  const { data: claimed } = await db.from("payments").update({ status: "success" })
    .eq("reference", reference).eq("status", "pending").select();
  if (!claimed || !claimed.length) return;
  const { data: u } = await db.from("users").select().eq("id", pay.user_id).single();
  const base = Math.max(Date.now(), u.access_until ? new Date(u.access_until).getTime() : 0);
  await db.from("users").update({ access_until: new Date(base + PLAN_DAYS * DAY).toISOString() }).eq("id", u.id);
}

const app = express();
app.use(express.static(path.join(__dirname, "public")));

// Paystack calls this after a payment. It must read the raw body to check the signature.
app.post("/api/paystack-webhook", express.raw({ type: "*/*" }), async function (req, res) {
  const sig = crypto.createHmac("sha512", E.PAYSTACK_SECRET_KEY || "").update(req.body).digest("hex");
  if (sig !== req.headers["x-paystack-signature"]) return res.sendStatus(401);
  try {
    const ev = JSON.parse(req.body.toString());
    if (ev.event === "charge.success") await applyPayment(ev.data.reference);
    res.sendStatus(200);
  } catch (e) { console.error(e); res.sendStatus(500); }
});

app.use(express.json({ limit: "10kb" }));

function auth(req, res, next) {
  try {
    req.uid = jwt.verify((req.headers.authorization || "").replace("Bearer ", ""), E.JWT_SECRET).uid;
    next();
  } catch (e) { res.status(401).json({ error: "Please log in again." }); }
}

app.post("/api/signup", async function (req, res) {
  const b = req.body || {};
  const name = String(b.name || "").trim(), phone = digits(b.phone);
  const email = String(b.email || "").trim().toLowerCase(), pw = String(b.password || "");
  if (name.length < 2 || phone.length < 9 || phone.length > 15 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || pw.length < 6)
    return res.status(400).json({ error: "Check your details and try again." });
  const { data, error } = await db.from("users").insert({
    name: name, phone: phone, email: email,
    password_hash: await bcrypt.hash(pw, 10),
    trial_ends_at: new Date(Date.now() + TRIAL_DAYS * DAY).toISOString()
  }).select().single();
  if (error) {
    const dup = error.code === "23505";
    return res.status(dup ? 409 : 500).json({ error: dup ? "An account with this email or phone already exists. Log in instead." : "Couldn’t create the account. Try again." });
  }
  res.json({ token: sign(data), user: pub(data) });
});

app.post("/api/login", async function (req, res) {
  const id = String((req.body || {}).id || "").trim().toLowerCase(), pw = String((req.body || {}).password || "");
  const col = id.indexOf("@") > -1 ? ["email", id] : ["phone", digits(id)];
  const { data } = await db.from("users").select().eq(col[0], col[1]).maybeSingle();
  if (!data || !(await bcrypt.compare(pw, data.password_hash)))
    return res.status(401).json({ error: "Wrong email, phone number or password." });
  res.json({ token: sign(data), user: pub(data) });
});

app.get("/api/me", auth, async function (req, res) {
  const { data } = await db.from("users").select().eq("id", req.uid).maybeSingle();
  if (!data) return res.status(401).json({ error: "Please log in again." });
  res.json({ user: pub(data) });
});

app.post("/api/pay", auth, async function (req, res) {
  const { data: u } = await db.from("users").select().eq("id", req.uid).single();
  const reference = "osc_" + crypto.randomBytes(8).toString("hex");
  const amount = Number(E.PRICE_PESEWAS);
  await db.from("payments").insert({ reference: reference, user_id: u.id, amount: amount });
  const r = await paystack("/transaction/initialize", {
    method: "POST",
    body: JSON.stringify({ email: u.email, amount: amount, currency: "GHS", reference: reference, callback_url: E.SITE_URL + "/?paid=" + reference })
  });
  if (!r.status) return res.status(502).json({ error: "Couldn’t start the payment. Try again." });
  res.json({ url: r.data.authorization_url });
});

app.get("/api/verify", auth, async function (req, res) {
  const ref = String(req.query.reference || "");
  const { data: pay } = await db.from("payments").select().eq("reference", ref).maybeSingle();
  if (!pay || pay.user_id !== req.uid) return res.status(404).json({ error: "Payment not found." });
  await applyPayment(ref);
  const { data } = await db.from("users").select().eq("id", req.uid).single();
  res.json({ user: pub(data) });
});

app.get("/api/config", function (req, res) {
  res.json({ price: Number(E.PRICE_PESEWAS) / 100 });
});

app.listen(E.PORT || 3000, function () { console.log("Oracle ScriptCam server running"); });

