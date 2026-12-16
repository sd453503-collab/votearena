const express = require("express");
const mongoose = require("mongoose");
const crypto = require("crypto");

const app = express();
const PORT = process.env.PORT || 3000;

// CORS FIX
app.use((req, res, next) => {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type");

  if (req.method === "OPTIONS") {
    return res.sendStatus(204);
  }

  next();
});

app.use(express.json());

const MONGODB_URI = process.env.MONGODB_URI;
const BOT_TOKEN = process.env.BOT_TOKEN;

// MongoDB connection
mongoose.connect(MONGODB_URI)
  .then(() => console.log("MongoDB Connected"))
  .catch(err => console.error("MongoDB Error:", err));

// Participant Schema
const participantSchema = new mongoose.Schema({
  telegramId: {
    type: String,
    required: true,
    unique: true
  },
  firstName: String,
  username: String,
  participantId: {
    type: String,
    unique: true
  },
  registeredAt: {
    type: Date,
    default: Date.now
  }
});

const Participant = mongoose.model(
  "Participant",
  participantSchema
);

// Telegram Web App verification
function verifyTelegramData(initData) {
  if (!BOT_TOKEN || !initData) return null;

  const params = new URLSearchParams(initData);
  const hash = params.get("hash");

  if (!hash || !/^[a-f0-9]{64}$/i.test(hash)) return null;

  params.delete("hash");

  const dataCheckString = [...params.entries()]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([key, value]) => `${key}=${value}`)
    .join("\n");

  const secretKey = crypto
    .createHmac("sha256", "WebAppData")
    .update(BOT_TOKEN)
    .digest();

  const calculatedHash = crypto
    .createHmac("sha256", secretKey)
    .update(dataCheckString)
    .digest("hex");

  if (!crypto.timingSafeEqual(
    Buffer.from(hash, "hex"),
    Buffer.from(calculatedHash, "hex")
  )) {
    return null;
  }

  const authDate = Number(params.get("auth_date"));

  if (!authDate || Date.now() / 1000 - authDate > 86400) {
    return null;
  }

  try {
    return JSON.parse(params.get("user"));
  } catch {
    return null;
  }
}

// Home route
app.get("/", (req, res) => {
  res.json({
    status: "online",
    message: "VoteArena Backend is running!"
  });
});

// Health checks
app.get("/health", (req, res) => {
  res.json({ status: "healthy" });
});

app.get("/healthz", (req, res) => {
  res.json({ status: "healthy" });
});

// Participant Registration
app.post("/api/register", async (req, res) => {
  try {
    const { initData } = req.body;
    const user = verifyTelegramData(initData);

    if (!user || !user.id) {
      return res.status(401).json({
        success: false,
        message: "Telegram verification failed"
      });
    }

    const telegramId = String(user.id);

    let participant = await Participant.findOne({ telegramId });

    if (participant) {
      return res.json({
        success: true,
        message: "Already registered",
        participantId: participant.participantId
      });
    }

    const participantId = crypto.randomUUID();

    participant = await Participant.create({
      telegramId,
      firstName: user.first_name || "",
      username: user.username || "",
      participantId
    });

    return res.status(201).json({
      success: true,
      message: "Registration successful",
      participantId: participant.participantId
    });

  } catch (error) {
    console.error("Registration Error:", error);

    res.status(500).json({
      success: false,
      message: "Registration failed"
    });
  }
});

app.listen(PORT, "0.0.0.0", () => {
  console.log(`VoteArena running on port ${PORT}`);
});
