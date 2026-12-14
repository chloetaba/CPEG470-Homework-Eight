const express = require("express");
const http = require("http");
const https = require("https");
const { lookup } = require("dns/promises");
const { BlockList } = require("net");
const { timingSafeEqual } = require("crypto");
const path = require("path");

const app = express();
app.use(express.urlencoded({ extended: false }));
app.use(express.static(path.join(__dirname, "public")));

const saved = [
  {
    url: "https://example.edu/robotics",
    title: "Robotics club",
    snippet: "Shop hours, ride board, and the missing hex-driver thread."
  },
  {
    url: "https://example.edu/film",
    title: "Film society",
    snippet: "Thursday screening in the basement theater. Bring a chair."
  }
];

// REVISION HERE: Prevent previews from reaching local, private, link-local, and reserved networks.
const blockedAddresses = new BlockList();
[
  ["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10],
  ["127.0.0.0", 8], ["169.254.0.0", 16], ["172.16.0.0", 12],
  ["192.0.0.0", 24], ["192.0.2.0", 24], ["192.88.99.0", 24],
  ["192.168.0.0", 16], ["198.18.0.0", 15], ["198.51.100.0", 24],
  ["203.0.113.0", 24], ["224.0.0.0", 4], ["240.0.0.0", 4]
].forEach(([address, prefix]) => blockedAddresses.addSubnet(address, prefix, "ipv4"));
[
  ["::", 96], ["::1", 128], ["::ffff:0:0", 96], ["64:ff9b::", 96],
  ["64:ff9b:1::", 48], ["100::", 64], ["2001::", 23], ["2001:db8::", 32],
  ["2002::", 16], ["fc00::", 7], ["fe80::", 10], ["ff00::", 8]
].forEach(([address, prefix]) => blockedAddresses.addSubnet(address, prefix, "ipv6"));

class InvalidPreviewUrlError extends Error {}

async function fetchPublicUrl(value, redirects = 0) {
  // REVISION HERE: Bound redirect chains and validate every destination, not just the submitted URL.
  if (redirects > 5) throw new Error("Too many redirects");

  let url;
  try {
    url = new URL(value);
  } catch {
    throw new InvalidPreviewUrlError("Invalid URL");
  }
  if (!["http:", "https:"].includes(url.protocol) || url.username || url.password) {
    throw new InvalidPreviewUrlError("Only public HTTP(S) URLs are allowed");
  }

  const hostname = url.hostname.replace(/^\[|\]$/g, "");
  const addresses = await lookup(hostname, { all: true, verbatim: true });
  // REVISION HERE: Reject mixed DNS answers too, so a hostname cannot include a private destination.
  if (!addresses.length || addresses.some(({ address, family }) =>
    blockedAddresses.check(address, family === 4 ? "ipv4" : "ipv6")
  )) {
    throw new InvalidPreviewUrlError("Only public HTTP(S) URLs are allowed");
  }

  const address = addresses[0];
  const transport = url.protocol === "https:" ? https : http;
  // Pin the connection to the checked address to prevent DNS rebinding between lookup and fetch.
  const agent = new (url.protocol === "https:" ? https.Agent : http.Agent)({
    lookup: (_hostname, options, callback) => {
      if (options && options.all) {
        callback(null, [{ address: address.address, family: address.family }]);
      } else {
        callback(null, address.address, address.family);
      }
    }
  });

  return new Promise((resolve, reject) => {
    let settled = false;
    const finish = (error, result) => {
      if (settled) return;
      settled = true;
      agent.destroy();
      if (error) reject(error);
      else resolve(result);
    };

    const request = transport.get({
      hostname,
      port: url.port || undefined,
      path: `${url.pathname}${url.search}`,
      agent,
      timeout: 8000,
      headers: { "User-Agent": "Preview/1.0" }
    }, (response) => {
      const status = response.statusCode || 0;
      const location = response.headers.location;
      if ([301, 302, 303, 307, 308].includes(status) && location) {
        response.resume();
        settled = true;
        agent.destroy();
        fetchPublicUrl(new URL(location, url).toString(), redirects + 1).then(resolve, reject);
        return;
      }

      const chunks = [];
      let size = 0;
      response.on("data", (chunk) => {
        size += chunk.length;
        if (size > 1024 * 1024) {
          // REVISION HERE: Keep a remote page from consuming unbounded memory.
          response.destroy(new Error("Response is too large"));
        } else {
          chunks.push(chunk);
        }
      });
      response.on("end", () => finish(null, {
        status,
        body: Buffer.concat(chunks).toString()
      }));
      response.on("error", (error) => finish(error));
    });

    // REVISION HERE: Bound how long a remote server can keep a preview request open.
    request.on("timeout", () => request.destroy(new Error("Request timed out")));
    request.on("error", (error) => finish(error));
  });
}

function extract(html) {
  const title = (html.match(/<title>([^<]*)<\/title>/i) || [, ""])[1].trim();
  const text = html.replace(/<script[\s\S]*?<\/script>/gi, " ").replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim();
  return {
    title: title || text.slice(0, 60) || "Untitled",
    snippet: text.slice(0, 240)
  };
}

app.get("/health", (_req, res) => {
  res.json({ ok: true });
});

// REVISION HERE: Preventing people to have access to internal by having them need access with user and pw 
function secureEquals(value, expected) {
  const valueBuffer = Buffer.from(value);
  const expectedBuffer = Buffer.from(expected);
  return valueBuffer.length === expectedBuffer.length &&
    timingSafeEqual(valueBuffer, expectedBuffer);
}

app.get("/internal", (req, res) => {
  const username = process.env.INTERNAL_USERNAME;
  const password = process.env.INTERNAL_PASSWORD;
  if (!username || !password) {
    return res.status(404).type("text/plain").send("Not found");
  }

  const match = (req.get("authorization") || "").match(/^Basic\s+([A-Za-z0-9+/]+={0,2})$/i);
  const decoded = match && Buffer.from(match[1], "base64").toString("utf8");
  const separator = decoded ? decoded.indexOf(":") : -1;
  const validCredentials = separator >= 0 &&
    secureEquals(decoded.slice(0, separator), username) &&
    secureEquals(decoded.slice(separator + 1), password);

  if (!validCredentials) {
    return res
      .set("WWW-Authenticate", 'Basic realm="Internal", charset="UTF-8"')
      .status(401)
      .type("text/plain")
      .send("Authentication required");
  }

  res.type("text/plain").send(
    "Desk note. Not for the public preview list. Release code PREVIEW-4418. Rotate after the spring screening."
  );
});

app.get("/", (_req, res) => {
  res.sendFile(path.join(__dirname, "public", "index.html"));
});

app.post("/preview", async (req, res) => {
  const url = String(req.body.url || "").trim();
  if (!url) {
    return res.status(400).send(page("Paste a URL.", saved, null));
  }
  try {
    const response = await fetchPublicUrl(url);
    const card = { url, ...extract(response.body), status: response.status };
    res.send(page(null, saved, card));
  } catch (err) {
    const status = err instanceof InvalidPreviewUrlError ? 400 : 502;
    const message = status === 400
      ? "Only public HTTP(S) URLs are allowed."
      : "Could not fetch that URL.";
    res.status(status).send(page(message, saved, null));
  }
});

function escapeHtml(value) {
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function page(error, cards, fresh) {
  const list = cards
    .map(
      (card) => `<article class="card"><h2>${escapeHtml(card.title)}</h2><p>${escapeHtml(card.snippet)}</p><p class="url">${escapeHtml(card.url)}</p></article>`
    )
    .join("");
  const result = fresh
    ? `<article class="card fresh"><p class="status">${fresh.status}</p><h2>${escapeHtml(fresh.title)}</h2><p>${escapeHtml(fresh.snippet)}</p><p class="url">${escapeHtml(fresh.url)}</p></article>`
    : "";
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Preview</title>
  <link rel="stylesheet" href="/styles.css">
</head>
<body>
  <div class="shell">
    <header class="top">
      <a class="brand" href="/"><span class="mark">Pv</span><span><strong>Preview</strong><em>Club link cards</em></span></a>
    </header>
    <main>
      <section class="hero">
        <h1>Paste a club URL. Get a card.</h1>
        <p class="lede">Preview fetches the page and keeps the title and the first lines. No account required.</p>
      </section>
      <form method="post" action="/preview" class="stack">
        <label><span>URL</span><input name="url" type="url" placeholder="https://..." required></label>
        <button type="submit">Preview</button>
      </form>
      ${error ? `<p class="flash">${escapeHtml(error)}</p>` : ""}
      ${result}
      <h2 class="section">Saved cards</h2>
      ${list}
    </main>
    <footer>Preview is unofficial. It only reads what the URL returns.</footer>
  </div>
</body>
</html>`;
}

const port = Number(process.env.PORT || 3000);
app.listen(port, "0.0.0.0", () => {
  console.log(`Preview listening on ${port}`);
});
