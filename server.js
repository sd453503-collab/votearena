const express = require("express");
const mongoose = require("mongoose");
const crypto = require("crypto");

const app = express();

app.set("trust proxy", 1);

app.use(express.json({ limit: "20kb" }));

app.use((req, res, next) => {
  res.header("Access-Control-Allow-Origin", "*");
  res.header("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  res.header("Access-Control-Allow-Headers", "Content-Type");

  if (req.method === "OPTIONS") {
    return res.sendStatus(204);
  }

  next();
});

const BOT_TOKEN = process.env.BOT_TOKEN;
const MONGODB_URI = process.env.MONGODB_URI;

if (!BOT_TOKEN || !MONGODB_URI) {
  console.error("Missing BOT_TOKEN or MONGODB_URI");
  process.exit(1);
}

// Participant database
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
    required: true,
    unique: true
  },

  ipHash: {
    type: String,
    unique: true,
    sparse: true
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

// Verify Telegram Mini App
function verifyTelegram(initData) {
  try {
    const params = new URLSearchParams(initData);
    const hash = params.get("hash");

    if (!hash) return null;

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

    const hashBuffer = Buffer.from(hash, "hex");
    const calculatedBuffer = Buffer.from(calculatedHash, "hex");

    if (
      hashBuffer.length !== calculatedBuffer.length ||
      !crypto.timingSafeEqual(hashBuffer, calculatedBuffer)
    ) {
      return null;
    }

    const authDate = Number(params.get("auth_date"));

    if (
      !authDate ||
      Date.now() / 1000 - authDate > 86400
    ) {
      return null;
    }

    const userData = params.get("user");

    if (!userData) return null;

    return JSON.parse(userData);

  } catch (error) {
    return null;
  }
}

// Hash IP address instead of storing raw IP
function getIPHash(ip) {
  return crypto
    .createHmac("sha256", BOT_TOKEN)
    .update(ip)
    .digest("hex");
}

// Health check
app.get("/", (req, res) => {
  res.send("VoteArena Backend Running");
});

app.get("/health", (req, res) => {
  res.json({
    status: "healthy",
    database: mongoose.connection.readyState === 1
      ? "connected"
      : "disconnected"
  });
});

app.get("/healthz", (req, res) => {
  res.json({ status: "healthy" });
});

// Registration
app.post("/api/register", async (req, res) => {
  try {
    if (mongoose.connection.readyState !== 1) {
      return res.status(503).json({
        success: false,
        message: "Database unavailable. Try again later."
      });
    }

    const { initData } = req.body;

    if (!initData) {
      return res.status(400).json({
        success: false,
        message: "Missing Telegram data"
      });
    }

    const telegramUser = verifyTelegram(initData);

    if (!telegramUser || !telegramUser.id) {
      return res.status(401).json({
        success: false,
        message: "Invalid Telegram verification"
      });
    }

    const telegramId = String(telegramUser.id);

    // Check Telegram ID
    const existingUser = await Participant.findOne({
      telegramId
    });

    if (existingUser) {
      return res.status(409).json({
        success: false,
        message: "Already registered"
      });
    }

    // Get visitor IP
    let ip = req.ip || req.socket.remoteAddress;

    if (!ip) {
      return res.status(400).json({
        success: false,
        message: "Could not verify IP address"
      });
    }

    if (ip.startsWith("::ffff:")) {
      ip = ip.substring(7);
    }

    const ipHash = getIPHash(ip);

    // Check duplicate IP
    const existingIP = await Participant.findOne({
      ipHash
    });

    if (existingIP) {
      return res.status(403).json({
        success: false,
        message: "Registration rejected: This IP has already been used."
      });
    }

    // Create participant
    const participant = new Participant({
      telegramId,
      firstName: telegramUser.first_name || "",
      username: telegramUser.username || "",
      participantId: "VA" + crypto.randomBytes(5).toString("hex").toUpperCase(),
      ipHash
    });

    await participant.save();

    return res.json({
      success: true,
      message: "Registration successful",
      participantId: participant.participantId
    });

  } catch (error) {
    if (error.code === 11000) {
      return res.status(403).json({
        success: false,
        message: "Registration rejected: Duplicate registration detected."
      });
    }

    console.error("Registration Error:", error);

    return res.status(500).json({
      success: false,
      message: "Registration failed. Please try again."
    });
  }
});

// Start server
const PORT = process.env.PORT || 3000;

app.listen(PORT, () => {
  console.log("VoteArena server running on port " + PORT);
});

// MongoDB connection
mongoose.connect(MONGODB_URI, {
  serverSelectionTimeoutMS: 10000
})
.then(async () => {
  await Participant.init();
  console.log("MongoDB Connected");
})
.catch(error => {
  console.error("MongoDB Error:", error);
});
