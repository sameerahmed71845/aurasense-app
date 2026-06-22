// ═══════════════════════════════════════════════════════
// AuraSense — Full Backend Server
// Gemini AI + MongoDB Atlas + JWT Auth
// Run: node server.js
// ═══════════════════════════════════════════════════════

const express = require('express');
const cors = require('cors');
const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
require('dotenv').config();

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'aurasense_secret_key_2025';

// ── Middleware ──────────────────────────────────────────
app.use(cors({ origin: '*' }));
app.use(express.json({ limit: '20mb' }));
app.use(express.static('public'));

// ── MongoDB Connection ──────────────────────────────────
mongoose.connect(process.env.MONGODB_URI)
  .then(() => console.log('✓ MongoDB Atlas connected successfully'))
  .catch(err => console.error('✗ MongoDB connection error:', err.message));

// ══════════════════════════════════════════════════════
// DATABASE SCHEMAS
// ══════════════════════════════════════════════════════

// User Schema
const userSchema = new mongoose.Schema({
  name:      { type: String, required: true },
  email:     { type: String, required: true, unique: true, lowercase: true },
  password:  { type: String, required: true },
  age:       String,
  gender:    String,
  work:      String,
  sleep:     String,
  water:     String,
  screen:    String,
  stress:    String,
  exercise:  String,
  caffeine:  String,
  createdAt: { type: Date, default: Date.now }
});

// Migraine Attack Log Schema
const logSchema = new mongoose.Schema({
  userId:    { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  date:      { type: String, required: true },
  time:      String,
  pain:      { type: Number, min: 1, max: 10 },
  duration:  Number,
  location:  String,
  symptoms:  [String],
  triggers:  [String],
  sleep:     Number,
  water:     Number,
  notes:     String,
  createdAt: { type: Date, default: Date.now }
});

// Medicine Log Schema
const medSchema = new mongoose.Schema({
  userId:    { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  name:      { type: String, required: true },
  type:      String,
  purpose:   String,
  date:      { type: String, default: () => new Date().toLocaleDateString('en-IN') },
  createdAt: { type: Date, default: Date.now }
});

const User      = mongoose.model('User', userSchema);
const AttackLog = mongoose.model('AttackLog', logSchema);
const Medicine  = mongoose.model('Medicine', medSchema);

// ══════════════════════════════════════════════════════
// AUTH MIDDLEWARE
// ══════════════════════════════════════════════════════
function authMiddleware(req, res, next) {
  const token = req.headers.authorization?.split(' ')[1];
  if (!token) return res.status(401).json({ error: 'No token provided' });
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    res.status(401).json({ error: 'Invalid or expired token. Please log in again.' });
  }
}

// ══════════════════════════════════════════════════════
// AUTH ROUTES
// ══════════════════════════════════════════════════════

// SIGNUP
app.post('/api/auth/signup', async (req, res) => {
  try {
    const { name, email, password, age, gender, work } = req.body;
    if (!name || !email || !password)
      return res.status(400).json({ error: 'Name, email and password are required' });
    if (password.length < 6)
      return res.status(400).json({ error: 'Password must be at least 6 characters' });

    const existing = await User.findOne({ email: email.toLowerCase() });
    if (existing)
      return res.status(400).json({ error: 'An account with this email already exists' });

    const hashedPassword = await bcrypt.hash(password, 12);
    const user = await User.create({ name, email, password: hashedPassword, age, gender, work });

    const token = jwt.sign({ userId: user._id, email: user.email }, JWT_SECRET, { expiresIn: '30d' });
    res.json({
      token,
      user: { id: user._id, name: user.name, email: user.email, age: user.age, gender: user.gender, work: user.work }
    });
  } catch (err) {
    console.error('Signup error:', err);
    res.status(500).json({ error: 'Signup failed. Please try again.' });
  }
});

// LOGIN
app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    if (!email || !password)
      return res.status(400).json({ error: 'Email and password are required' });

    const user = await User.findOne({ email: email.toLowerCase() });
    if (!user)
      return res.status(400).json({ error: 'Account not found. Please sign up first.' });

    const isMatch = await bcrypt.compare(password, user.password);
    if (!isMatch)
      return res.status(400).json({ error: 'Incorrect password. Please try again.' });

    const token = jwt.sign({ userId: user._id, email: user.email }, JWT_SECRET, { expiresIn: '30d' });
    res.json({
      token,
      user: {
        id: user._id, name: user.name, email: user.email,
        age: user.age, gender: user.gender, work: user.work,
        sleep: user.sleep, water: user.water, screen: user.screen,
        stress: user.stress, exercise: user.exercise, caffeine: user.caffeine
      }
    });
  } catch (err) {
    console.error('Login error:', err);
    res.status(500).json({ error: 'Login failed. Please try again.' });
  }
});

// GET PROFILE
app.get('/api/auth/profile', authMiddleware, async (req, res) => {
  try {
    const user = await User.findById(req.user.userId).select('-password');
    if (!user) return res.status(404).json({ error: 'User not found' });
    res.json({ user });
  } catch (err) {
    res.status(500).json({ error: 'Failed to get profile' });
  }
});

// UPDATE PROFILE
app.put('/api/auth/profile', authMiddleware, async (req, res) => {
  try {
    const { name, age, gender, work, sleep, water, screen, stress, exercise, caffeine } = req.body;
    const user = await User.findByIdAndUpdate(
      req.user.userId,
      { name, age, gender, work, sleep, water, screen, stress, exercise, caffeine },
      { new: true }
    ).select('-password');
    res.json({ user });
  } catch (err) {
    res.status(500).json({ error: 'Failed to update profile' });
  }
});

// ══════════════════════════════════════════════════════
// ATTACK LOG ROUTES
// ══════════════════════════════════════════════════════

// GET all logs
app.get('/api/logs', authMiddleware, async (req, res) => {
  try {
    const logs = await AttackLog.find({ userId: req.user.userId }).sort({ createdAt: -1 });
    res.json({ logs });
  } catch (err) {
    res.status(500).json({ error: 'Failed to get logs' });
  }
});

// ADD new log
app.post('/api/logs', authMiddleware, async (req, res) => {
  try {
    const { date, time, pain, duration, location, symptoms, triggers, sleep, water, notes } = req.body;
    if (!date) return res.status(400).json({ error: 'Date is required' });
    const log = await AttackLog.create({
      userId: req.user.userId, date, time, pain, duration,
      location, symptoms, triggers, sleep, water, notes
    });
    res.json({ log });
  } catch (err) {
    res.status(500).json({ error: 'Failed to save log' });
  }
});

// DELETE one log
app.delete('/api/logs/:id', authMiddleware, async (req, res) => {
  try {
    await AttackLog.findOneAndDelete({ _id: req.params.id, userId: req.user.userId });
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ error: 'Failed to delete log' });
  }
});

// DELETE all logs
app.delete('/api/logs', authMiddleware, async (req, res) => {
  try {
    await AttackLog.deleteMany({ userId: req.user.userId });
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ error: 'Failed to clear logs' });
  }
});

// ══════════════════════════════════════════════════════
// MEDICINE ROUTES
// ══════════════════════════════════════════════════════

// GET medicines
app.get('/api/medicines', authMiddleware, async (req, res) => {
  try {
    const medicines = await Medicine.find({ userId: req.user.userId }).sort({ createdAt: -1 });
    res.json({ medicines });
  } catch (err) {
    res.status(500).json({ error: 'Failed to get medicines' });
  }
});

// ADD medicine
app.post('/api/medicines', authMiddleware, async (req, res) => {
  try {
    const { name, type, purpose } = req.body;
    if (!name) return res.status(400).json({ error: 'Medicine name is required' });
    await Medicine.findOneAndDelete({
      userId: req.user.userId,
      name: { $regex: new RegExp(`^${name}$`, 'i') }
    });
    const medicine = await Medicine.create({ userId: req.user.userId, name, type, purpose });
    res.json({ medicine });
  } catch (err) {
    res.status(500).json({ error: 'Failed to save medicine' });
  }
});

// ══════════════════════════════════════════════════════
// GEMINI AI ROUTE
// ══════════════════════════════════════════════════════
const GEMINI_API_KEY = process.env.GEMINI_API_KEY;
const GEMINI_MODEL = 'gemini-2.5-flash-lite';
const GEMINI_MODEL_FALLBACK = 'gemini-flash-latest';
const geminiUrl = (model) =>
  `https://generativelanguage.googleapis.com/v1beta/models/${model}:generateContent?key=${GEMINI_API_KEY}`;

app.post('/api/chat', async (req, res) => {
  try {
    const { prompt, system, imageBase64, imageType } = req.body;
    if (!prompt) return res.status(400).json({ error: 'prompt is required' });

    const parts = [];
    if (imageBase64) parts.push({ inline_data: { mime_type: imageType || 'image/jpeg', data: imageBase64 } });
    parts.push({ text: prompt });

    const body = {
      contents: [{ role: 'user', parts }],
      systemInstruction: {
        parts: [{ text: system || 'You are AuraSense AI wellness assistant. Be compassionate, practical, and medically responsible. Never directly diagnose. Use simple HTML formatting.' }]
      },
      generationConfig: { maxOutputTokens: 1500, temperature: 0.7 }
    };

    let response = await fetch(geminiUrl(GEMINI_MODEL), {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body)
    });

    if (!response.ok && (response.status === 404 || response.status === 429)) {
      response = await fetch(geminiUrl(GEMINI_MODEL_FALLBACK), {
        method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body)
      });
    }

    if (!response.ok) {
      const error = await response.json();
      console.error('Gemini error:', error.error?.message);
      return res.status(response.status).json({ error: error.error?.message || 'AI error' });
    }

    const data = await response.json();
    const text = data.candidates?.[0]?.content?.parts?.[0]?.text || 'Unable to generate response.';
    res.json({ text });

  } catch (err) {
    console.error('AI route error:', err);
    res.status(500).json({ error: err.message });
  }
});

// ── Health check ─────────────────────────────────────────
app.get('/api/health', (req, res) => {
  res.json({
    status: 'ok',
    message: 'AuraSense running!',
    db: mongoose.connection.readyState === 1 ? 'connected' : 'disconnected'
  });
});

// ── Start ─────────────────────────────────────────────────
app.listen(PORT, () => {
  console.log('');
  console.log('🧠 AuraSense Server Running! (Gemini + MongoDB)');
  console.log(`   Local:   http://localhost:${PORT}`);
  console.log(`   Health:  http://localhost:${PORT}/api/health`);
  console.log('');
});