require('dotenv').config();
const express    = require('express');
const cors       = require('cors');
const helmet     = require('helmet');
const rateLimit  = require('express-rate-limit');
const Anthropic  = require('@anthropic-ai/sdk');
const nodemailer = require('nodemailer');
const { v4: uuidv4 } = require('uuid');

const app  = express();
const PORT = process.env.PORT || 3001;

// ── ANTHROPIC CLIENT ─────────────────────────────────────────────────────────
const anthropic = new Anthropic({ apiKey: process.env.ANTHROPIC_API_KEY });

// ── IN-MEMORY STORES (replace with DB later for production scale) ─────────────
// users[email] = { id, email, createdAt, totalQuestions, sessions[] }
const users = new Map();
// otps[email]  = { code, expiresAt }
const otps  = new Map();
// sessions[token] = { email, createdAt, expiresAt }
const sessions = new Map();

// ── EMAIL TRANSPORTER ─────────────────────────────────────────────────────────
const mailer = nodemailer.createTransport({
  service: 'gmail',
  auth: {
    user: process.env.EMAIL_USER,
    pass: process.env.EMAIL_PASS   // Gmail App Password
  }
});

// ── MIDDLEWARE ────────────────────────────────────────────────────────────────
app.use(helmet({ contentSecurityPolicy: false }));
app.use(cors({
  origin: process.env.FRONTEND_URL || '*',
  methods: ['GET', 'POST'],
  allowedHeaders: ['Content-Type', 'Authorization']
}));
app.use(express.json({ limit: '50kb' }));

// Global rate limit
app.use(rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 100,
  message: { error: 'Too many requests. Please try again later.' }
}));

// OTP rate limit — max 5 OTP requests per 15 min per IP
const otpLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 5,
  message: { error: 'Too many OTP requests. Please wait 15 minutes.' }
});

// Answer rate limit — max 30 answers per hour per IP
const answerLimiter = rateLimit({
  windowMs: 60 * 60 * 1000,
  max: 30,
  message: { error: 'Hourly question limit reached. Please try again later.' }
});

// ── AUTH MIDDLEWARE ───────────────────────────────────────────────────────────
function requireAuth(req, res, next) {
  const token = req.headers.authorization?.replace('Bearer ', '');
  if (!token) return res.status(401).json({ error: 'Not authenticated.' });

  const session = sessions.get(token);
  if (!session) return res.status(401).json({ error: 'Session expired. Please log in again.' });
  if (Date.now() > session.expiresAt) {
    sessions.delete(token);
    return res.status(401).json({ error: 'Session expired. Please log in again.' });
  }

  req.user = users.get(session.email);
  req.token = token;
  next();
}

// ── ROUTES ────────────────────────────────────────────────────────────────────

// Health check
app.get('/health', (req, res) => {
  res.json({ status: 'ok', timestamp: new Date().toISOString() });
});

// Send OTP
app.post('/auth/send-otp', otpLimiter, async (req, res) => {
  const { email } = req.body;
  if (!email || !isValidEmail(email)) {
    return res.status(400).json({ error: 'Valid email required.' });
  }

  const code = Math.floor(100000 + Math.random() * 900000).toString();
  otps.set(email.toLowerCase(), {
    code,
    expiresAt: Date.now() + 10 * 60 * 1000 // 10 minutes
  });

  try {
    await mailer.sendMail({
      from: `"InterviewAI" <${process.env.EMAIL_USER}>`,
      to: email,
      subject: `${code} — Your InterviewAI login code`,
      html: `
        <div style="font-family:sans-serif;max-width:400px;margin:0 auto;padding:32px">
          <h2 style="color:#00e5a0;margin-bottom:8px">⚡ InterviewAI</h2>
          <p style="color:#666;font-size:14px;margin-bottom:24px">Your one-time login code:</p>
          <div style="background:#07090f;border-radius:12px;padding:24px;text-align:center">
            <span style="font-size:36px;font-weight:800;letter-spacing:.2em;color:#e6edf3">${code}</span>
          </div>
          <p style="color:#999;font-size:12px;margin-top:20px">Expires in 10 minutes. Do not share this code.</p>
        </div>
      `
    });
    res.json({ success: true, message: 'OTP sent to ' + email });
  } catch (err) {
    console.error('Email error:', err.message);
    res.status(500).json({ error: 'Failed to send email. Check server config.' });
  }
});

// Verify OTP → create session
app.post('/auth/verify-otp', (req, res) => {
  const { email, code } = req.body;
  if (!email || !code) return res.status(400).json({ error: 'Email and code required.' });

  const record = otps.get(email.toLowerCase());
  if (!record) return res.status(400).json({ error: 'No OTP found. Request a new one.' });
  if (Date.now() > record.expiresAt) {
    otps.delete(email.toLowerCase());
    return res.status(400).json({ error: 'OTP expired. Request a new one.' });
  }
  if (record.code !== code.toString()) {
    return res.status(400).json({ error: 'Incorrect code. Try again.' });
  }

  otps.delete(email.toLowerCase());

  // Create or get user
  const lEmail = email.toLowerCase();
  if (!users.has(lEmail)) {
    users.set(lEmail, {
      id: uuidv4(),
      email: lEmail,
      createdAt: new Date().toISOString(),
      totalQuestions: 0,
      plan: 'free'
    });
  }

  // Create session (7 days)
  const token = uuidv4();
  sessions.set(token, {
    email: lEmail,
    createdAt: Date.now(),
    expiresAt: Date.now() + 7 * 24 * 60 * 60 * 1000
  });

  const user = users.get(lEmail);
  res.json({
    success: true,
    token,
    user: { email: user.email, totalQuestions: user.totalQuestions, plan: user.plan }
  });
});

// Get current user
app.get('/auth/me', requireAuth, (req, res) => {
  const u = req.user;
  res.json({ email: u.email, totalQuestions: u.totalQuestions, plan: u.plan });
});

// Logout
app.post('/auth/logout', requireAuth, (req, res) => {
  sessions.delete(req.token);
  res.json({ success: true });
});

// Stream answer
app.post('/answer', requireAuth, answerLimiter, async (req, res) => {
  const { question, resume, jobDescription, interviewType, answerStyle } = req.body;

  if (!question?.trim()) return res.status(400).json({ error: 'Question is required.' });
  if (!resume?.trim())   return res.status(400).json({ error: 'Resume is required.' });
  if (question.length > 500) return res.status(400).json({ error: 'Question too long.' });
  if (resume.length > 8000)  return res.status(400).json({ error: 'Resume too long (max 8000 chars).' });

  // Update usage counter
  req.user.totalQuestions = (req.user.totalQuestions || 0) + 1;

  // Style instructions
  const styleMap = {
    short:    'Answer in exactly 3–4 sentences. Lead with the direct answer. No preamble.',
    detailed: 'Give a thorough answer with specific examples, reasoning, and context.',
    bullets:  'Answer in exactly 4–5 bullet points. One line each. No intro sentence.',
    star:     'Use STAR format: one sentence each for Situation, Task, Action, Result.'
  };

  const typeMap = {
    both:       'Could be technical or behavioral — adapt accordingly.',
    technical:  'This is a technical question. Be specific, use correct terminology.',
    hr:         'This is a behavioral/HR question. Focus on values, experience, soft skills.',
    case:       'This is a case study. Think aloud with structured reasoning.',
    leadership: 'Focus on leadership, decision-making, team management, outcomes.'
  };

  const jdSection = jobDescription
    ? `\nJOB DESCRIPTION:\n${jobDescription.slice(0, 2000)}\n`
    : '';

  const systemPrompt = `You are an expert interview coach answering live interview questions on behalf of a candidate.

CANDIDATE RESUME:
${resume.slice(0, 6000)}
${jdSection}
INTERVIEW TYPE: ${typeMap[interviewType] || typeMap.both}

RULES:
1. ${styleMap[answerStyle] || styleMap.short}
2. Base every answer strictly on the candidate's resume — never invent experience.
3. Never say "I would" — say "I have" or "I did".
4. Skip openers like "Great question", "Certainly", "Of course".
5. If the question is unrelated to their background, briefly acknowledge and pivot to closest relevant experience.
6. Sound natural and confident, not rehearsed.
7. For weaknesses/failures, give an honest answer with a genuine mitigation.`;

  // Set SSE headers for streaming
  res.setHeader('Content-Type', 'text/event-stream');
  res.setHeader('Cache-Control', 'no-cache');
  res.setHeader('Connection', 'keep-alive');
  res.setHeader('X-Accel-Buffering', 'no');
  res.flushHeaders();

  try {
    const stream = await anthropic.messages.stream({
      model: 'claude-sonnet-4-6',
      max_tokens: 400,
      system: systemPrompt,
      messages: [{ role: 'user', content: question }]
    });

    for await (const chunk of stream) {
      if (chunk.type === 'content_block_delta' && chunk.delta?.text) {
        res.write(`data: ${JSON.stringify({ text: chunk.delta.text })}\n\n`);
      }
    }

    res.write('data: [DONE]\n\n');
    res.end();
  } catch (err) {
    console.error('Anthropic error:', err.message);
    res.write(`data: ${JSON.stringify({ error: err.message })}\n\n`);
    res.end();
  }
});

// Stats (for future admin dashboard)
app.get('/stats', requireAuth, (req, res) => {
  res.json({
    yourQuestions: req.user.totalQuestions,
    memberSince: req.user.createdAt,
    plan: req.user.plan
  });
});

// ── HELPERS ───────────────────────────────────────────────────────────────────
function isValidEmail(e) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e);
}

// Cleanup expired sessions every hour
setInterval(() => {
  const now = Date.now();
  for (const [token, session] of sessions.entries()) {
    if (now > session.expiresAt) sessions.delete(token);
  }
  for (const [email, otp] of otps.entries()) {
    if (now > otp.expiresAt) otps.delete(email);
  }
}, 60 * 60 * 1000);

// ── START ─────────────────────────────────────────────────────────────────────
app.listen(PORT, () => {
  console.log(`\n⚡ InterviewAI Backend running on port ${PORT}`);
  console.log(`   Anthropic key: ${process.env.ANTHROPIC_API_KEY ? '✅ Set' : '❌ MISSING'}`);
  console.log(`   Email user:    ${process.env.EMAIL_USER ? '✅ Set' : '❌ MISSING'}\n`);
});
