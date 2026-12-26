import cors from "cors"
import debug from "debug"
import createDOMPurify from "dompurify"
import express from "express"
import rateLimit from "express-rate-limit"
import { JSDOM } from "jsdom"
import { marked } from "marked"
import { MongoClient } from "mongodb"
import { isIPv6 } from "node:net"
import { rateComment } from "./moderation.js"

// Refuse to start without these. Without TRUSTED_PROXY_CIDR, every LAN client would share NPM's
// address, and with it a single rate limit, with nothing to show for it but the odd 429.
const missing = ["MONGODB_URI", "TRUSTED_PROXY_CIDR"].filter(name => !process.env[name])
if (missing.length > 0) {
    console.error(`Missing required env var(s): ${missing.join(", ")}`)
    process.exit(1)
}

const config = {
    mongoUri: process.env.MONGODB_URI,
    trustedProxyCidr: process.env.TRUSTED_PROXY_CIDR,

    port: parseInt(process.env.PORT, 10) || 3000,
    dbName: process.env.MONGODB_DB || "one137-web",
    collectionName: process.env.MONGODB_COLLECTION || "comments",
    allowedOriginRE: process.env.ALLOWED_ORIGIN_RE || "^https://one137\\.dev$",

    // Read/write limits:
    rateLimitWindow: parseInt(process.env.RATE_LIMIT_WINDOW_MS, 10) || 5 * 60 * 1000,
    writeRateLimit: parseInt(process.env.WRITE_RATE_LIMIT, 10) || 5,
    readRateLimit: parseInt(process.env.READ_RATE_LIMIT, 10) || 60,
    // New comments from all clients together: each costs an Ollama run and a Telegram message, and
    // an attacker with enough addresses gets past any per-client limit
    globalRateLimitWindow: parseInt(process.env.GLOBAL_RATE_LIMIT_WINDOW_MS, 10) || 60 * 60 * 1000,
    globalWriteRateLimit: parseInt(process.env.GLOBAL_WRITE_RATE_LIMIT, 10) || 30,
    maxComments: parseInt(process.env.MAX_COMMENTS, 10) || 100,

    // These 3 values should be identical on the frontend:
    maxAuthorLength: parseInt(process.env.MAX_AUTHOR_LENGTH, 10) || 50,
    maxMessageLength: parseInt(process.env.MAX_MESSAGE_LENGTH, 10) || 5000,
    // Reject comments written in less than 3sec (most likely bots):
    minSubmitTime: parseInt(process.env.MIN_SUBMIT_TIME_MS, 10) || 3000,

    // Telegram logging:
    telegramToken: process.env.TELEGRAM_TOKEN,
    telegramChatId: process.env.TELEGRAM_CHAT_ID,

    // AI moderation (moderation.js). Without OLLAMA_URL, every new comment is held for review.
    ollamaUrl: process.env.OLLAMA_URL,
    ollamaModel: process.env.OLLAMA_MODEL || "qwen3.5:4b",
    ollamaTimeout: parseInt(process.env.OLLAMA_TIMEOUT_MS, 10) || 20000,
}

const app = express()

// Logging 

debug.enable("server *")

/**
 * Send message to Telegram chat
 * @param {string} text - Message to send
 * @returns {Promise<void>}
 */
async function sendTelegram(text) {
  try {
    if (!config.telegramToken || !config.telegramChatId) return

    await fetch(`https://api.telegram.org/bot${config.telegramToken}/sendMessage`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        chat_id: config.telegramChatId,
        text: text.length > 4096 ? text.slice(0, 4095) + "…" : text, // Telegram's limit
      })
    })
  } catch (err) {
    debug('server | ERROR |')('Telegram notification failed:', err) // Don't call log() again!
  }
}

async function log(level, ...args) { 
    const levelPrint = ['warn', 'error'].includes(level) ? level.toUpperCase() : level
    debug(`server | ${levelPrint} |`)(...args)

    if (level !== 'debug') {
        await sendTelegram(args.join('\n\n'))
    }
}

// Middleware setup

app.disable("x-powered-by")
app.set("trust proxy", config.trustedProxyCidr)
// maxMessageLength UTF-16 units take at most 3 bytes each in UTF-8, plus the other fields
app.use(express.json({ limit: "16kb" }))
app.use(cors({ origin: new RegExp(config.allowedOriginRE) }))

// MongoDB setup

const client = new MongoClient(config.mongoUri)
let isConnected = false

async function connect() {
    try {
        await client.connect()
        await client.db("admin").command({ ping: 1 })
        isConnected = true
        log('debug', "Connected to MongoDB")
    } catch (error) {
        log('error', "Could not connect to MongoDB:", error)
        process.exit(1)
    }
}

// Input parsing, cleanup and validation

// Configure marked (parse markdown to html)
marked.setOptions({
    headerIds: false,
    mangle: false,
    breaks: true,
    gfm: true,
    silent: true
})

// Initialize DOMPurify (limit allowed html tags)
const { window } = new JSDOM("")
const DOMPurify = createDOMPurify(window)

// Input validation helpers
const isValidInput = (input, maxLength) => {
    return input &&
           typeof input === "string" &&
           input.trim().length > 0 &&
           input.trim().length <= maxLength
}
const isValidSubmissionTime = (timestamp) => {
    const submissionTime = Date.now() - parseInt(timestamp)
    return !isNaN(submissionTime) && submissionTime >= config.minSubmitTime
}
// pageName is the URL's last path segment, which browsers percent-encode: printable ASCII only.
// Anything else (e.g. newlines) could forge lines of the Telegram notice, and the query parser
// turns ?pageName[$ne]=x into an object, which Mongo would read as an operator.
const isValidPageName = (pageName) => typeof pageName === "string" && /^[!-~]{1,200}$/.test(pageName)

// Route handlers

// NPM passes CF-Connecting-IP on only from cloudflared, else req.ip is the peer NPM saw
const getClientIp = (req) => req.headers['cf-connecting-ip'] ?? req.ip

// Rate limits count an IPv6 client by its /56, the block an ISP usually hands a single customer:
// counted by address, any host with a /64 would be billions of clients, each with its own limit.
// express-rate-limit v8 does this itself: on upgrading, use its ipKeyGenerator(ip) instead.
const rateLimitKey = (req) => {
    const ip = getClientIp(req)
    if (!isIPv6(ip) || ip.includes(".")) return ip // IPv4, or IPv4-mapped: a single host already
    const [head, tail] = ip.toLowerCase().split("::")
    const left = head ? head.split(":") : []
    const right = tail ? tail.split(":") : []
    const groups = tail === undefined ? left : [...left, ...Array(8 - left.length - right.length).fill("0"), ...right]
    return groups.map(group => group.padStart(4, "0")).join("").slice(0, 56 / 4) + "::/56"
}

const healthCheckHandler = (req, res) => {
    log('debug', `GET /health from ${getClientIp(req)}`)
    res.status(isConnected ? 200 : 500).json({ status: isConnected ? "ok" : "error" })
}

const getCommentsHandler = async (req, res) => {
    const pageName = req.query.pageName
    log('debug', `GET /comments for ${pageName} from ${getClientIp(req)}`)

    if (!isValidPageName(pageName)) {
        log('debug', "GET /comments rejected: missing or invalid pageName parameter")
        return res.status(400).json({ error: "Invalid pageName" })
    }
    if (!isConnected) {
        log('error', 'GET /comments failed: MongoDB not connected')
        return res.status(503).json({ error: "Service unavailable" })
    }

    try {
        const comments = await client
            .db(config.dbName)
            .collection(config.collectionName)
            .find({ pageName, status: "approved" })
            .project({ author: 1, message: 1, timestamp: 1 })
            .sort({ timestamp: -1 })
            .limit(config.maxComments)
            .toArray()

        res.json(comments)
    } catch (error) {
        log('error', "GET /comments error:", error)
        res.status(500).json({ error: "Failed to fetch comments" })
    }
}

const addCommentHandler = async (req, res) => {
    const pageName = req.query.pageName
    log('debug', `POST /comments for ${pageName} from ${getClientIp(req)}`)
    if (!isConnected) {
        log('error', 'POST /comments failed: MongoDB not connected')
        return res.status(503).json({ error: "Service unavailable" })
    }

    const { author, message, email, timestamp } = req.body

    // Rejections are logged at debug level, i.e. not sent to Telegram: anyone can trigger them, as
    // often as they like, and the alerts group would be flooded with them.

    // Spam checks (email is a honeypot: the frontend hides that field, so only bots fill it)
    if (email || !isValidSubmissionTime(timestamp)) {
        log('debug', 'POST /comments rejected: spam check failed')
        return res.status(400).json({ error: "Invalid submission" })
    }

    // Input validation
    if (!isValidPageName(pageName)) {
        log('debug', "POST /comments rejected: missing or invalid pageName parameter")
        return res.status(400).json({ error: "Invalid pageName" })
    }
    if (!isValidInput(author, config.maxAuthorLength) || !isValidInput(message, config.maxMessageLength)) {
        log('debug', 'POST /comments rejected: invalid input length')
        return res.status(400).json({ error: "Invalid input" })
    }

    const sanitizedAuthor = author.trim()
    const sanitizedMessage = message.trim()

    // Convert markdown to HTML and sanitize
    const renderedMarkdown = marked.parse(sanitizedMessage)
    const cleanHtml = DOMPurify.sanitize(renderedMarkdown, {
        ALLOWED_TAGS: ["p", "br", "em", "code", "pre", "ul", "ol", "li", "blockquote"],
        ALLOWED_ATTR: []
    })

    // Rate the text readers will see rather than the markdown: character references (&#105;...)
    // and stripped markup would otherwise read differently to the model than on the page
    const rendered = window.document.createElement("div")
    rendered.innerHTML = cleanHtml
    const displayedMessage = rendered.textContent

    // Store the comment unpublished first, so that it is kept whatever happens during moderation
    const comments = client.db(config.dbName).collection(config.collectionName)
    let insertedId
    try {
        ({ insertedId } = await comments.insertOne({
            pageName,
            author: sanitizedAuthor,
            message: cleanHtml,
            timestamp: new Date(),
            clientIp: getClientIp(req),
            clientUserAgent: req.headers['user-agent'],
            status: "pending",
        }))
    } catch (error) {
        log('error', 'POST /comments error:', error)
        return res.status(500).json({ error: "Failed to add entry" })
    }

    // Publish it on a LOW or MID score (MID gets flagged below); HIGH and any failure leave it
    // pending, for review. Statuses: pending -> approved (by the AI or by hand) or rejected (by hand).
    const moderation = await rateComment(
        { author: sanitizedAuthor, message: displayedMessage },
        { url: config.ollamaUrl, model: config.ollamaModel, timeoutMs: config.ollamaTimeout })
    let status = "pending"
    try {
        const newStatus = ["LOW", "MID"].includes(moderation.score) ? "approved" : "pending"
        await comments.updateOne({ _id: insertedId }, { $set: { status: newStatus, moderation } })
        status = newStatus
    } catch (error) {
        log('error', 'POST /comments: could not save the moderation result:', error)
    }

    const published = status === "approved"
    const flagged = published && moderation.score === "MID"
    // The message and the reason are clipped so that the whole stays within Telegram's 4096
    // characters: the command, the one paragraph no visitor or model wrote, then always arrives
    // whole and last, below any look-alike a message might contain
    const clip = (text, max) => text.length > max ? text.slice(0, max) + "…" : text
    log(published && !flagged ? 'info' : 'warn',
        `New comment on https://one137.dev/${pageName}: ${!published ? "HELD for review" : flagged ? "published, FLAGGED" : "published"}`,
        `author: ${sanitizedAuthor}\nmessage:\n${clip(sanitizedMessage, 3000)}`,
        `${moderation.score} (${moderation.model}, ${moderation.ms} ms): ${clip(moderation.reason, 300)}`,
        `Change status in mongosh: db.getSiblingDB("${config.dbName}").getCollection("${config.collectionName}")`
            + `.updateOne({_id: ObjectId("${insertedId}")}, {$set: {status: "approved/rejected"}})`)

    res.status(201).json({ status })
}

// Route creation with rate limiters

// Per client. Failed requests count too: rejected submissions would otherwise go unlimited
const createLimiter = (max) => rateLimit({
    windowMs: config.rateLimitWindow,
    max,
    keyGenerator: rateLimitKey,
    message: { error: "Too many requests, please try again later" }
})

const writeLimiter = createLimiter(config.writeRateLimit)
const readLimiter = createLimiter(config.readRateLimit)

// All clients together, after the per-client limit. Only stored comments count (201): a bot failing
// the spam checks would otherwise use up everyone's quota.
const globalWriteLimiter = rateLimit({
    windowMs: config.globalRateLimitWindow,
    max: config.globalWriteRateLimit,
    keyGenerator: () => "all",
    skipFailedRequests: true,
    message: { error: "Too many comments right now, please try again later" }
})

// Express 4 ignores an async handler's rejection, and Node exits on it: turn it into a 500 instead
const safe = (handler) => (req, res, next) => handler(req, res).catch(next)

app.get("/comments-api/health", readLimiter, healthCheckHandler)
app.get("/comments-api/comments", readLimiter, safe(getCommentsHandler))
app.post("/comments-api/comments", writeLimiter, globalWriteLimiter, safe(addCommentHandler))

// Graceful shutdown

async function shutdown() {
    log('info', "Shutting down gracefully...")
    if (client) {
        await client.close()
    }
    process.exit(0)
}

process.on("SIGTERM", shutdown)
process.on("SIGINT", shutdown)

// Start server

await connect()
if (!config.ollamaUrl) log('warn', "OLLAMA_URL is not set: every new comment will be held for review")
app.listen(config.port, () => log('info', `Comments API listening on port ${config.port}`))

